# Migrating from ingress-nginx

`fastwaf migrate ingress-nginx` turns the ModSecurity settings of ingress-nginx into `FastWafPolicy` objects, one per
Ingress that has ModSecurity on, and reports everything it could not carry over. For FastWAF's
[own gateway](../gateway/index.md) it also translates external authentication, basic authentication and cookie
affinity. It does not convert the routing
itself: convert the Ingresses to HTTPRoutes first (for example with ingress2gateway), then attach the generated
policies to those routes.

## Steps

1. Export what ingress-nginx runs, or let the command read it from the cluster:

    ```sh
    kubectl get ingress -A -o yaml > ingresses.yaml
    kubectl -n ingress-nginx get configmap ingress-nginx-controller -o yaml > controller-configmap.yaml
    ```

2. Translate:

    ```sh
    fastwaf migrate ingress-nginx --file ingresses.yaml --file controller-configmap.yaml \
      --out policies.yaml --route-policies route-policies.yaml --report report.json
    # or: fastwaf migrate ingress-nginx --from-cluster --kubeconfig ~/.kube/config --out policies.yaml
    ```

3. Read the report on stderr. `not translated:` lines are settings the policies do not carry; `note:` lines are
   translations with a difference.
4. Check the route names in `spec.targetRefs` (see [route names](#route-names)) and compile with your routes:

    ```sh
    kubectl get httproute -A -o yaml > routes.yaml
    fastwaf compile --policy policies.yaml --policy routes.yaml
    ```

5. Apply in `monitor` mode first, watch the audit log and tune with [exclusions](tuning-exclusions.md), then switch to
   `enforce-known`.

## Where settings come from

| ingress-nginx | Scope | Read as |
|---|---|---|
| annotation `nginx.ingress.kubernetes.io/enable-modsecurity` | Ingress | ModSecurity on or off for the Ingress; wins over the ConfigMap |
| ConfigMap `enable-modsecurity` | all Ingresses | the default of the above (off when absent) |
| annotation `nginx.ingress.kubernetes.io/enable-owasp-core-rules` | Ingress | CRS on or off; wins over the ConfigMap |
| ConfigMap `enable-owasp-modsecurity-crs` | all Ingresses | the default of the above (off when absent) |
| ConfigMap `modsecurity-snippet` | all Ingresses | directives applied first |
| annotation `nginx.ingress.kubernetes.io/modsecurity-snippet` | Ingress | directives applied after the ConfigMap's |
| annotation `nginx.ingress.kubernetes.io/modsecurity-transaction-id` | Ingress | reported: FastWAF uses the gateway's `x-request-id` |

The `modsecurity.conf` bundled with ingress-nginx sets `SecRuleEngine DetectionOnly`. An Ingress whose snippets do not
set `SecRuleEngine On` therefore becomes `mode: monitor`, which is what it did before. ModSecurity without the CRS
becomes `signatures.enabled: false` (custom rules are reported).

## Directives

| Directive | Policy (`spec.defaults`) |
|---|---|
| `SecRuleEngine On` / `DetectionOnly` | `mode: enforce-known` / `mode: monitor` |
| `SecRuleEngine Off` | no policy for the Ingress (reported) |
| `SecRuleRemoveById 942100 920350` | `signatures.disabledRules` |
| `SecRuleRemoveById 942100-942199` | `signatures.disabledRules` with the ids of the embedded CRS inside the range |
| `SecRuleRemoveByTag attack-sqli` | an exclusion with `tags` on `paths: ["/*"]` (CRS tags are kept on FastWAF rules) |
| `SecRuleUpdateTargetById 942100 "!ARGS:comment"` | an exclusion with `ruleIds` and `fields` |
| `SecRuleUpdateTargetByTag attack-xss "!ARGS:html"` | an exclusion with `tags` and `fields` |
| `SecAction "...,setvar:tx.blocking_paranoia_level=2"` (`tx.paranoia_level` in CRS 3) | `signatures.blockingParanoia` (`paranoia_level` also sets detection) |
| `setvar:tx.detection_paranoia_level=3` (`tx.executing_paranoia_level` in CRS 3) | `signatures.detectionParanoia` |
| `setvar:tx.inbound_anomaly_score_threshold=10` | `signatures.inboundThreshold` |
| `SecRule REQUEST_URI "@beginsWith /upload" "id:1001,phase:1,pass,nolog,ctl:ruleRemoveById=942100"` | an exclusion with `ruleIds` on `paths: ["/upload/*"]` (reported: `/uploads` is not covered) |
| `... ctl:ruleRemoveTargetById=942100;ARGS:password` | an exclusion with `ruleIds`, `paths` and `fields` |
| `... ctl:ruleRemoveByTag=attack-xss`, `ctl:ruleRemoveTargetByTag=attack-xss;ARGS:q` | an exclusion with `tags` (and `fields`) |
| `SecRequestBodyLimit 2097152` | `bodyLimits.maxBodyBytes` (limited to 1Ki..16Mi) |
| `SecRequestBodyLimitAction Reject` / `ProcessPartial` | `bodyLimits.oversizeAction: block` / `allowUninspected` |
| `Include .../owasp-modsecurity-crs/...` | the CRS is on |

A detection paranoia level below the blocking level is raised to it, as FastWAF requires.

Excluded targets map to exclusion fields: `ARGS:x` to `x` (any parameter or top-level body member), `ARGS_GET:x` to
`/query/x`, `ARGS_POST:x` to `/body/x`, `REQUEST_COOKIES:x` to `/cookies/x`, `REQUEST_HEADERS:X` to `/headers/x`.
Simple path conditions are `REQUEST_URI` or `REQUEST_FILENAME` with `@beginsWith`, `@streq`, or `@rx` on an anchored
literal (`^/admin/`, `^/login$`); FastWAF matches the normalized path without the query string (a note says so).

## Authentication and session affinity

With `--route-policies routes.yaml` the command also writes one
[`FastWafRoutePolicy`](../gateway/reference/routepolicy.md) per Ingress that has one of these annotations. These objects
work on FastWAF's own gateway only; without the flag the annotations are reported.

| Annotation | Route policy |
|---|---|
| `auth-url` with the cluster name of a Service | `authentication.external.backendRef` and `.path` |
| `auth-url: https://$host/oauth2/auth` | the same, with the Service that another Ingress in the input serves that path with |
| `auth-signin`, `auth-signin-redirect-param` | `.signInUrl` without the return address, `.returnParameter` |
| `auth-response-headers` | `.responseHeaders` |
| `auth-type: basic`, `auth-realm` | `authentication.basic` |
| `auth-secret` | `.secretRef`; the report has the command that creates the Secret with the type the policy needs |
| `affinity: cookie` | `sessionAffinity` |
| `session-cookie-name`, `session-cookie-max-age` or `-expires`, `session-cookie-samesite` | `.cookieName`, `.maxAgeSeconds`, `.sameSite` |

Differences to know:

- The service of `auth-url` gets a [fixed set of request headers](../gateway/reference/routepolicy.md#authentication-by-your-own-service),
  not all of them.
- With basic authentication nginx passes the password on to the backend; FastWAF does so only with
  `forwardCredentials: true`.
- A route has one kind of authentication. nginx asks for both when an Ingress has `auth-url` and `auth-type`.
- Users get a new affinity cookie, so a session can move to another pod once at the switch.

Not translated are services outside the cluster, addresses with nginx variables, `auth-method`, `auth-snippet`,
`auth-proxy-set-headers`, `global-auth-url`, digest authentication, `auth-tls-*` and `upstream-hash-by`. **An Ingress
whose authentication is not translated gives a route without authentication**: search the report for
`without this authentication` before you switch traffic.

## Reported, not translated

- custom `SecRule`s that detect or block (`deny`, `block`, `setvar`, `chain`, conditions on anything but the path),
  path conditions with regular expressions, and `ctl:ruleEngine` on a path;
- regex selectors (`!ARGS:/^json\./`), whole collections (`!ARGS`), name collections (`ARGS_NAMES`) and added targets;
- `setvar`s without a FastWAF setting (`tx.allowed_methods`, `tx.crs_exclusions_*`, the outbound threshold) and
  invalid values;
- audit and debug logging (`SecAuditEngine`, `SecAuditLog*`, `SecDebugLog*`): FastWAF writes its own
  [audit log](../reference/audit-log.md);
- body access and response settings (`SecRequestBodyAccess`, `SecResponseBody*`): FastWAF inspects request bodies
  within `bodyLimits`, and responses with [`responseInspection`](../reference/fastwafpolicy.md#responseinspection);
- any other directive, and lines that do not parse.

## Route names

Each policy targets HTTPRoutes by name in the Ingress's namespace:

| `--route-name` | Assumes |
|---|---|
| `ingress` (default) | one HTTPRoute with the Ingress's name |
| `ingress-host` | one HTTPRoute per host, `<ingress>-<host>` with dots replaced by dashes (`*` becomes `wildcard`, no host gives `<ingress>-all-hosts`) |

When your routes are named otherwise, edit `spec.targetRefs` before applying; a policy whose routes do not exist is
reported `TargetNotFound`. The policy keeps the Ingress's name and has the annotation
`fastwaf.franshub.io/migrated-from`.
