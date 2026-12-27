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
| objects (`bodyLimits`, `limits`, `signatures`, `timeouts`, `audit`, `blockResponse`, `openapi.violationScores`, `responseInspection`, `protocols.*`, `ipReputation`, `geo`, `tlsFingerprint`, `loginProtection`, `webhooks`, `pageScripts`, `botProtection`, `apiDiscovery`, `fileScan`, `accessControl`, `csrf`, `securityHeaders`, `ddosProtection`) | merged field by field |
| `openapi.sources` | the whole list is replaced (specifications are a unit) |
| `staticRules`, `virtualPatches`, `virtualPatchRefs`, `rateLimits`, `signatures.ruleSetRefs`, `ipReputation.ruleSetRefs`, `responseInspection.dlp.rules`, `geo.rules`, `tlsFingerprint.rules`, `loginProtection.endpoints`, `webhooks.endpoints`, `pageScripts.scripts`, `botProtection.rules`, `accessControl.rules`, `protocols.ai.mcp.toolRules`, `protocols.ai.llm.tokenBudgets` | concatenated, keyed by `name`, `id` or `pack`; a more specific level replaces an item with the same key |
| `virtualPatchOverrides.disabledPacks`, `virtualPatchOverrides.disabledRules`, `virtualPatchOverrides.enforcedPacks` | each list replaced as a whole; Gateway `overrides` win; a pack in the merged `enforcedPacks` applies in full whatever the other two lists and `virtualPatchDefaults` say |
| `ipReputation.categories`, `protocols.graphql.fieldCosts` | merged key by key |
| other lists of these blocks (`paths`, `methods`, `tools`, `models`, `contentTypes`) and `protocols.ai.promptInjection` | replaced as a whole |
| `exclusions` | concatenated; keyed by attachment level and position |
| `signatures.disabledRules`, `signatures.families` | union, and key by key (a Gateway policy cannot turn back on a signature rule that a route policy turned off) |

In `loginProtection.endpoints` and `botProtection.rules` the first match decides, so items of `overrides` come before all
others. A protection with an `enabled` field that `overrides` configures is on, unless they say `enabled: false`.

`callerIdentity` is replaced as a whole. Rules on claims in `overrides` (`accessControl`, `toolRules`, `tokenBudgets`) use
the merged `callerIdentity`, so put it into the same `overrides`; otherwise a route policy chooses whose tokens count.

## Conflicts

Several policies at the same level and target: the oldest `creationTimestamp` wins (ties by `namespace/name`); the
others get `Accepted=False` with reason `Conflicted` for that ancestor.

## Routes with several parents

A route can be attached to several Gateways, or to several listeners of one Gateway. The controller attaches a route
to a listener by the Gateway API rules: `sectionName` and `port` of the `parentRef` (when set) select the listener, its
`allowedRoutes` admit the route's namespace (`Same`, the default; `All`; `Selector` on the namespace labels) and kind
(`kinds`, or by protocol: HTTP and HTTPS take `HTTPRoute` and `GRPCRoute`), and the listener's `hostname` intersects
one of the route's `hostnames` (a listener or route without hostnames matches any; `*.example.com` matches
`a.example.com` and `a.b.example.com`, not `example.com`). Listener policies therefore reach only the routes their
listener serves. A route that its Gateway accepted but that no listener admits by these rules keeps only the
Gateway-level policies. The data plane is not told through which parent a request
arrived, so the route has one policy for all of them. When the parents' policies differ, the controller merges the
Gateway and listener policies of every parent, then the route and route-rule policies, in one chain:

- the `overrides` of every parent's Gateway and listener policy apply to all of the route's traffic, so a second
  parent never lifts an owner's `overrides` (for example a listener policy on `https` also applies to requests that
  arrive on `http` when the route is attached to both);
- the `defaults` of the parents' policies are merged in the order of their namespace and name, so which of them wins
  is not tied to a parent; route-level policies still win over all of them;
- the route-level policies get a warning that the route is served through several parents.

When the `overrides` of two owners contradict each other (for example one sets `mode: strict` and the other
`mode: monitor`), no single policy keeps both. The controller then refuses the route: it is bound to a policy that
denies every request (static rule `fastwaf-conflicting-overrides`, strict, `failClosed`), and the route-level policies
report `Programmed=False` with reason `AmbiguousRoute`, naming the route and the owner policies whose `overrides`
conflict. Without a route-level policy, the Gateway and listener policies in the route's namespace report it. Owner
policies in other namespaces get a warning instead, so a route never changes the status of another namespace's
policy. Make the `overrides` agree, or attach the route to fewer parents (with `sectionName`, or as two routes).

Known limitation in 0.1: when listeners on the same port have overlapping hostnames (for example `a.example.com` and
`*.example.com`), the controller attaches a route to every listener whose hostname intersects the route's, while the
gateway sends each request only through the most specific listener. A route can then be refused for `overrides` of a
listener that never carries its traffic. The result fails closed (the route is denied, nothing is let through). Give
such listeners agreeing `overrides`, or pin the route with `sectionName`.

On Istio the data plane knows the listener of a request, so each listener keeps its own policy for the route and nothing
is combined; see [Istio](../gateways/istio.md#route-level-policies).

The same applies to gateways where the glue is per policy (kgateway, Traefik, `ExternalAuth`): a route-level policy
that targets routes on different Gateways or listeners gets one policy that keeps the `overrides` of all of them.

## Where policies live

A policy targets objects in its own namespace. A policy in a route's namespace controls that route; a Gateway-level
policy normally lives next to the Gateway and is managed by the platform team. Use `overrides` for settings the
platform team must be able to enforce. Each field is merged on its own: to keep a CVE rule pack on for every route,
name it in `overrides.virtualPatchOverrides.enforcedPacks` and set `overrides.mode` as well (see [CVE rule
packs](cve-packs.md#keep-packs-on-for-every-route)). In the same way, `overrides.mode: strict` does not stop a route
policy from setting `openapi.violationActions` of a class to `log` or `ignore`: to enforce the positive model on every
route, pin `overrides.openapi.violationActions` for every violation class as well (see [Per-class
actions](positive-model.md#per-class-actions)).

## Re-validation

The API server validates each policy with CEL rules. The controller validates again after merging (CEL cannot see
the merged result), and reports `Invalid` with the field path. For example `shadow: true` requires `mode: monitor` in
the merged result, and the merged `rateLimits` list may hold at most 16 entries, the Gateway owner's included.

When the merge fails, the most specific policies of the chain are left out one level at a time (route rule, then
route) until the merge succeeds. A route-level policy that does not merge with the Gateway or listener policy therefore
never takes the route out of the owner's settings: the route keeps the Gateway and listener `defaults` and `overrides`
(and is never treated as unmapped), the route-level policy reports `Accepted=False` with reason `Invalid` and the
merge error, and the Gateway or listener policy reports `fastwaf.franshub.io/RoutePolicies=False` with reason
`TenantMergeFailed`, naming the route and the policy that was left out. For a route with several parents only route
and route-rule policies are left out; if the Gateway and listener policies of the parents do not merge with each
other, the route is refused as described in [Routes with several parents](#routes-with-several-parents).
