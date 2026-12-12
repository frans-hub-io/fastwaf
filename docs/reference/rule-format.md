# Native rule format

Signature rules, virtual patches and user rule sets use one YAML format. The CRS rule set is shipped in it
(`rules/crs/v4.31.0/`).

```yaml
apiVersion: rules.fastwaf.franshub.io/v1
kind: RuleSet
metadata:
  name: shop-rules
  version: "1"
  source: "shop team"
rules:
  - id: "shop-0001"
    description: "Prototype pollution key in a JSON body"
    family: custom
    paranoia: 1
    severity: critical
    targets: [body.names]
    transforms: [lowercase]
    match: {contains: "__proto__"}
    tags: [attack-generic]
```

Reference a user rule set from a policy with `signatures.ruleSetRefs[].configMapRef`. Files are parsed with size and
depth limits; an unknown transform, target or operator rejects the rule with a diagnostic.

## Rule fields

| Field | Values |
|---|---|
| `id` | string, unique in the rule set; used by `disabledRules` and exclusions |
| `family` | `sqli`, `xss`, `rce`, `lfi`, `rfi`, `protocol`, `scanner`, `php`, `java`, `generic`, `custom` |
| `paranoia` | 1 to 4 |
| `severity` | `critical` (5 points), `error` (4), `warning` (3), `notice` (2) |
| `targets` | what to inspect (below) |
| `transforms` | applied in order before matching |
| `match` | exactly one operator (below), with optional `prefilter` literals |
| `tags` | free tags; exclusions can select by tag |
| `engine` | `linear` (default); `backtrack` is allowed only for rules the shipped `testoverride.yaml` lists |

## Targets

`method`, `path.raw`, `path.normalized`, `path.segments`, `query.names`, `query.values`, `headers.names`,
`headers.values` (optionally `headers.values:<name>`), `cookies.names`, `cookies.values`, `body.raw` (only when
no schema matched and the type is text), `body.names`, `body.freeText`, `multipart.filenames`, `multipart.partHeaders`.
Also `query.raw` and `uri.raw` (raw query string and raw request target).

`body.freeText` is the set of body fields the [type-aware model](../concepts/positive-model.md#type-aware-scanning)
considers free text; form and multipart fields appear as `/<name>`.

## Transforms

`none`, `lowercase`, `urlDecode`, `urlDecodeUni`, `htmlEntityDecode`, `jsDecode`, `cssDecode`, `escapeSeqDecode`,
`utf8ToUnicode`, `removeNulls`, `removeWhitespace`, `compressWhitespace`, `replaceComments`, `removeCommentsChar`,
`normalizePath`, `normalizePathWin`, `cmdLine`, `base64Decode` (output never longer than input).

## Operators (`match`)

| Operator | Meaning |
|---|---|
| `rx` | regular expression (linear-time engine; no look-around or back-references) |
| `pm` | set of phrases (Aho-Corasick) |
| `contains`, `beginsWith`, `endsWith`, `eq` | string comparisons |
| `detect` | a built-in detector: `sqli`, `xss` |
| `ipMatch` | list of addresses or CIDRs |
| `lengthGt` | value longer than a number of bytes |

A `prefilter` list of literals lets the engine skip a regular expression when none of the literals is present.

## Limits

Per pattern: compiled size at most 1 MiB (DFA 2 MiB); whole rule set at most 64 MiB compiled; regular expressions
are matched with a linear-time engine, so they cannot cause catastrophic backtracking. Every byte scanned and every
regular-expression call counts against the request budget (`timeouts.requestCpuBudget`).

## Virtual patches in a policy

A virtual patch embeds one rule in `FastWafPolicy.spec.*.virtualPatches[]`, with a required `comment`, an optional
`owner` and `expires`, and a stage: `count` (log only) or `block`. Patches run before routing, so they protect endpoints
that the specification does not describe. Expired patches drop out with a warning.

```yaml
virtualPatches:
  - id: vp-0042
    comment: "Known-bad parameter in the import endpoint until the fix ships"
    owner: team-orders
    expires: "2027-01-31T00:00:00Z"
    stage: block
    rule:
      targets: [body.names]
      transforms: [lowercase]
      match: {contains: "__proto__"}
      severity: critical
```
