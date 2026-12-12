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
| `match` | exactly one operator (below), with optional `prefilter` literals (`rx` only) |
| `tags` | free tags; exclusions can select by tag |
| `engine` | `linear` (default); `backtrack` (`rx` only) is allowed only for rules the shipped `testoverride.yaml` lists; the shipped CRS rule set lists none |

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
| `allOf` | every element must hold on the same transformed value (below) |

A `prefilter` list of literals lets the engine skip a regular expression when none of the literals is present.

### `allOf`

```yaml
match:
  allOf:
    - pm: [invokertransformer, instantiatetransformer]
    - rx: "(?i)\\b(?:runtime|processbuilder)\\b"
    - not:
        rx: "^[A-Za-z0-9_-]+$"
```

`allOf` is a list of 1 to 16 elements. Each element is `{rx: <regex>}` (the regex matches somewhere in the value),
`{pm: [<phrases>]}` (one of the phrases occurs, ASCII case-insensitive) or `{not: {rx: ...}}` / `{not: {pm: [...]}}`
(the inner element does not hold; `not` cannot be nested). The rule matches a field when **every** element holds on
the **same** value after the rule's transforms; elements matching different fields do not make a match. At least
one element must not be negated.

- Elements run on the linear engines only (each `rx` a linear-time regex, each `pm` an Aho-Corasick automaton);
  `engine: backtrack` and `prefilter` are rejected with `allOf`.
- The literals the first non-negated element requires (a regex's required literals, or a phrase list's phrases)
  are the rule's prefilter: when none occurs in the value, the rule is skipped. Without such literals the rule runs
  on every value of its targets.
- Elements run in order and stop at the first that fails. Each `rx` element counts as one regular-expression call
  and each element as a scan of the value against the request budget; each regex has the per-pattern limits below,
  and every element counts toward the compiled rule-set size.
- The CRS transpiler writes chained CRS rules whose later links test `MATCHED_VARS` as `allOf` (the head's operator
  first, negated links as `not`), so they need no look-ahead and no backtracking.

## Limits

Per pattern: compiled size at most 1 MiB (DFA 2 MiB); whole rule set at most 64 MiB compiled; regular expressions
are matched with a linear-time engine, so they cannot cause catastrophic backtracking. Every byte scanned and every
regular-expression call counts against the request budget (`timeouts.requestCpuBudget`); when it runs out, the
request gets `budget_exceeded` and the policy's failure mode.

A rule on `engine: backtrack` is bounded by a backtrack limit (10 000 steps per search). A search that hits it counts
as "no match" for that rule on that field: the request is not failed, the rule may still match another field,
`fastwaf_rule_backtrack_limit_total{rule}` is incremented and the audit line carries a `rule.backtrackLimit` note
(see [Metrics](metrics.md) and [Audit log](audit-log.md)).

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

## CVE rule packs

A CVE rule pack (`kind: VirtualPatchPack`) is a versioned set of virtual patches for one product, loaded from the
installation ConfigMap (on by default) or with `virtualPatchRefs` into the virtual-patch stage (see [CVE rule packs](../concepts/cve-packs.md)). A pack cannot be
loaded as a signature rule set, and a rule set cannot be loaded as a pack.

```yaml
apiVersion: rules.fastwaf.franshub.io/v1
kind: VirtualPatchPack
metadata:
  name: strapi
  version: 2026.12.0
  product: Strapi
rules:
  - id: strapi-0001
    description: "where traverses into an admin-user relation"
    advisories: [CVE-2026-27886, GHSA-rjg2-95x7-8qmx]
    affects: "@strapi/strapi >= 4.0.0, < 5.37.0"
    reviewBy: "2027-06-30"
    targets: [query.raw]
    transforms: [urlDecodeUni, lowercase]
    match: {rx: '(?:^|&)where\[(?:[^&]*?\[)?(?:createdby|updatedby)\]'}
```

| Field | Values |
|---|---|
| `metadata.name` | pack id, `^[a-z0-9][a-z0-9.-]{0,62}$`; the `pack` of `virtualPatchRefs` |
| `metadata.version`, `metadata.product` | required strings |
| `rules[].id` | must start with `<metadata.name>-`; used by `virtualPatchOverrides.disabledRules` |
| `rules[].advisories` | 1 to 16 advisory ids (CVE, GHSA, vendor) |
| `rules[].reviewBy` | required date `YYYY-MM-DD`; a date in the past is reported and the rule keeps applying |
| `rules[].stage` | `block` (default) or `count` |
| `rules[].affects` | affected versions, free text |
| `rules[].family`, `severity` | default `custom` and `critical` |
| other rule fields | as for rule sets above |

Rejected in packs, each with a diagnostic, and a pack with any error is rejected as a whole: `expires`, `action`
(packs never allow), `exclusions`, target exclusions (`!target`) and `engine: backtrack`. At most 256 rules per
pack and 1024 pack rules per policy.
