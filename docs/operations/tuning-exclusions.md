# Tuning false positives with exclusions

A false positive is a legitimate request that signatures score as an attack, typically a free-text field that
contains SQL keywords, code or markup. Fix it with a narrow **exclusion**, not by lowering the threshold or disabling a
rule everywhere.

## Workflow

1. Run the policy in `Monitor` mode, or with `blockingParanoia` below `detectionParanoia`.
2. Let `fastwaf tune` propose exclusions from what the rules would have refused.
3. Check each proposed field, write the reason into `comment`, and add the exclusion to the policy.
4. Compare the new policy with the old one on recorded requests.
5. Watch `fastwaf_exclusion_hits_total` and the audit field `excludedBy`, then move on to enforcing.

## Proposals from real traffic

```console
$ fastwaf tune
shop/orders-api  /api/orders/{id}/notes  /body/text
  rules 942100, 942190: 41 requests from 12 clients
  {...} matches any segment, not only those seen: /api/orders/1007/notes, /api/orders/1012/notes

58 requests refused by signature rules, 15 of them from clients that look like scanners.
41 requests would pass with 1 exclusion. Print them with -o yaml and check each field first.
Left out: 2 matches that too few clients sent (--min-clients).
```

`fastwaf tune` reads the logs of the pods. A pod keeps only its latest log, so give it files from your log storage for a
longer time: `fastwaf tune audit.jsonl`. Each file holds audit lines, whole or only their `fields`.

Attackers write to the same log. A proposal therefore needs three different client addresses (`--min-clients`), and the
requests of a client do not count when a virtual patch refused it or when rules refused it in ten or more places. This does
not prove that a request is legitimate: many addresses can belong to one attacker. Ask whether people write such text in
this field, and whether the application uses the field safely. If all your clients come through one address, fix the
[client IP](../concepts/client-ip.md) first or use `--min-clients 1`.

A rule reports only the first field it matches, and an excluded one. The number of requests that "would pass" is therefore
an upper bound: when the same rule also matches another field, the request is still refused. Run `fastwaf tune` again on
new logs after you added an exclusion.

In a path `{id}` and `{name}` match any one segment: `/api/{id}` covers `/api/search` as well. Compare the pattern with the
paths shown under it, and write the paths themselves when they are few. Requests to paths with escaped characters, and
patterns without a fixed part, get no proposal.

## Checking a policy before you enable it

`fastwaf test` runs recorded requests through a policy without a cluster. With `--baseline` it prints only what changes:

```sh
fastwaf test --policy new.yaml --baseline current.yaml --requests session.har
```

It exits with 1 when the new policy refuses a request that the current one passes, so a CI job can stop the change. The
requests are a HAR file from the developer tools of a browser, a test run or a proxy. To check a policy on live traffic,
use `mode: Monitor`.

The audit `location` and `field` of a finding map directly to an exclusion field: `location: body`, `field: /notes`
is `/body/notes`; `location: query`, `field: id` is `/query/id`; `header` and `cookie` become `/headers/<name>` and
`/cookies/<name>`; `location: path` is `/path`.

## An exclusion

This exclusion belongs to the `createOrder` operation of the `orders` specification in
[First policy](../getting-started/first-policy.md#3-add-the-api-specification), whose JSON body has a free-text
member `notes`:

```yaml
spec:
  defaults:
    exclusions:
      - name: order-notes
        comment: "free-form notes field legitimately contains SQL keywords"
        ruleIds: ["942100", "942190"]
        operations: [createOrder]
        fields: ["/body/notes"]
```

List every rule id reported for the field: SQL-like text in `notes` often matches more rules
than these two (for example 942270 and 942360), and a rule left out keeps scoring. To cover a whole attack family on
that field, use `families: [sqli]` instead of `ruleIds`.

An exclusion needs a `name`, a `comment` (the reason) and:

- **what to exclude**: at least one of `ruleIds`, `tags` or `families`;
- **where**: at least one of `operations` (operation ids from the specification), `paths`, or `fields`.

With `fields`, the exclusion takes these fields away from the rules it names, and nothing else: the same rule still finds
a match in every other field of the same request, wherever that field stands. Without `fields`, the rules are off for the
whole request on the named paths or operations. The raw query string (rule targets `query.raw` and `uri.raw`) is judged
without the parameters an exclusion names; the raw body (`body.raw`) is judged as a whole: only `/body`,
which covers every field of the body, excludes a rule that reads it.

`fields` syntax: `/body/<json-pointer>`, `/query/<name>`, `/headers/<name>`, `/cookies/<name>`, `/path`.
`paths` are [path patterns](../concepts/path-patterns.md), such as `/orders/{id}/notes`.
In a body pointer a `*` segment matches any array index: `/body/*/error/message` covers the `error.message` member of every
element of a top-level array, for example the lines of an NDJSON body.
An exclusion of rule id `X` also covers the split rule `X.full` that some translated CRS rules have.

An excluded finding is still written to the audit log, with its rule score and `counted: true`, but does not add to
`decision.score`. Its `excludedBy` is `exclusions/<name>`: the exclusion of that name in the effective (merged) policy
that decided the request, named in `policy.name` of the event. The comment is not in the audit event.
`policy.origins` of the event lists the contributing policies.

`fastwaf_exclusion_hits_total{policy=...}` counts suppressed findings per effective policy.

## Other tools, narrowest first

| Tool | When |
|---|---|
| Specify the field in the OpenAPI document with a format, `enum` or an anchored pattern | the field is not free text; the type-aware model stops scanning it ([details](../concepts/positive-model.md#type-aware-scanning)) |
| `exclusions` | a free-text field legitimately triggers a rule |
| `signatures.families` | a whole family is irrelevant (for example `php: false`) |
| `signatures.disabledRules` | a rule is wrong for the whole policy |
| `signatures.blockingParanoia` | keep high-paranoia rules in the log only |
| `inboundThreshold` | last resort; affects everything |

One built-in default already works like an exclusion for common browser traffic: the values of well-known vendor
cookies are not scanned ([Defaults for browser traffic](../concepts/signatures.md#defaults-for-browser-traffic));
turn it off with `signatures.inspectVendorCookies: true`. A body that is one JSON document is inspected
as JSON rather than as one string, whatever its type; that is not an exclusion, every finding still scores.

## Known false positives of the default profile

These are the most frequent remaining false positives of the 0.1 default profile (CRS v4.31.0 at paranoia level 1)
on the waf-comparison-project legitimate corpus of browser traffic
([False positives on browser traffic](../benchmarks/false-positives.md)). They come from fields that applications
own, so FastWAF does not exclude them by default: excluding them for everyone would stop inspection of fields that
some applications do read. If your traffic shows them, confirm in the audit log that the field is not one an attacker
can use against your application, then add a narrow exclusion. Replace the paths, operations and field names with
your own.

| Cause | Rule | What matches | Example exclusion |
|---|---|---|---|
| Java application server session cookies (WebLogic and similar `JSESSIONID` values with `!` separators) | 932330 | the `!-…` part of the cookie value reads as shell history expansion | `ruleIds: ["932330"]`, `fields: ["/cookies/JSESSIONID"]` |
| GraphQL request bodies | 932235, 942290 and other 932/942 rules | the query text in the body member `query` (selection sets, `{ … }`, keywords such as `union`) reads as shell or SQL syntax | `ruleIds: ["932235", "942290"]`, `paths: ["/graphql"]`, `fields: ["/body/query"]` |
| IAB US privacy string in the query (`us_privacy=1---`, `usp=1YNN`) | 942100 | libinjection reads `1---` as a number followed by an SQL comment | `ruleIds: ["942100"]`, `fields: ["/query/us_privacy"]` |
| JSON in a query parameter (tracking and configuration parameters that carry `{"…":…}`) | 942550 | JSON-based SQL injection pattern on a JSON value | `ruleIds: ["942550"]`, `fields: ["/query/<parameter>"]` |
| Akamai Bot Manager sensor posts (a JSON body `{"sensor_data":"…"}`, often `text/plain`, on a random path) | 932130, 933180, 934200, 941100, 942190 and other 93x/94x rules | the encoded sensor string reads as shell, PHP, Node.js, XSS and SQL syntax | `families: ["rce", "php", "generic", "xss", "sqli"]`, `fields: ["/body/sensor_data"]`, only on hosts behind Akamai Bot Manager |
| Elastic APM RUM intake (`POST /intake/v2/rum/events`, `application/x-ndjson`) | 931120 | a span whose `context.http.url` ends in `?` (an analytics or bot-manager beacon the page called): rule 931120 reads a value that starts with a URL scheme and ends in `?` as a remote file inclusion | `ruleIds: ["931120"]`, `paths: ["/intake/v2/rum/events"]`, `fields: ["/body/*/span/context/http/url"]` |

```yaml
spec:
  defaults:
    exclusions:
      - name: weblogic-session
        comment: "WebLogic session id: '!' separators match 932330"
        ruleIds: ["932330"]
        fields: ["/cookies/JSESSIONID"]
      - name: graphql-query
        comment: "GraphQL endpoint: query documents match shell and SQL syntax rules"
        ruleIds: ["932235", "942290"]
        paths: ["/graphql"]
        fields: ["/body/query"]
      - name: us-privacy
        comment: "IAB US privacy string 1--- matches libinjection"
        ruleIds: ["942100"]
        fields: ["/query/us_privacy"]
      - name: apm-span-url
        comment: "APM RUM spans: a called URL that ends in ? matches 931120"
        ruleIds: ["931120"]
        paths: ["/intake/v2/rum/events"]
        fields: ["/body/*/span/context/http/url"]
```

An NDJSON body is judged value by value, like the same lines as one JSON array: each line is a document at
`/<line>/…` (`/10/span/context/http/url`), and a value gets the findings it would get in a JSON body. So an
APM payload that carries a URL ending in `?` scores 5 on rule 931120 whichever way it is sent, and the exclusion above
covers both: the `*` segment stands for the line number (or array index). It does not matter that earlier
releases did not report it for NDJSON: they scanned the whole body as one string, where the rule's `^` and `$` never
matched a single value, and the same scan raised other rules on ordinary APM payloads (932235, 942190). Do not lower
the threshold or disable 931120 for this: exclude the one member on the one path.

Only add the Akamai exclusion to the policy of a host that uses Akamai Bot Manager, and keep it to the one body
member: an application that reads a body member named `sensor_data` would lose its inspection.

Keep each exclusion to the rules and fields the audit log shows. For GraphQL, an exclusion on `/body/query` leaves
the `variables` member inspected; prefer an OpenAPI operation for the endpoint so the exclusion can name it with
`operations`. Two more causes are visible on the same corpus and are better fixed at the source: rule 921140 on
`Cookie` headers that contain line breaks, and 931120 on URL parameters that end in `?`.

## Merging

Exclusions concatenate across levels; a Gateway-level exclusion applies to all routes below it. One in a more specific
policy, or in `overrides`, takes the place of another with the same `name`, so give exclusions of different policies
different names unless you mean to replace one. Use `overrides` on
the Gateway only for settings that routes must not change. Keep exclusions in the policy of the team that owns the
API, with a comment that names the reason and ideally a ticket.

## Review

Exclusions only ever reduce protection. Review them like firewall rules: each has an owner, a reason, and is removed
when the cause (an API change, a rule update) is gone. After a CRS update, expect different rule ids and re-check.
