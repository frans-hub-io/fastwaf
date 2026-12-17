# Tuning false positives with exclusions

A false positive is a legitimate request that signatures score as an attack, typically a free-text field that
contains SQL keywords, code or markup. Fix it with a narrow **exclusion**, not by lowering the threshold or disabling a
rule everywhere.

## Workflow

1. Run the policy in `monitor` mode, or with `blockingParanoia` below `detectionParanoia`, and collect audit events.
2. For each unwanted finding, note `rule`, `location` and `field`, and the operation (`request.operationId`) or path.
3. Add an exclusion that is as narrow as possible.
4. Watch `fastwaf_exclusion_hits_total` and the audit field `excludedBy` to confirm it works, then move on to enforcing.

```sh
kubectl -n fastwaf-system logs deployment/fastwaf-dataplane \
  | grep '"target":"audit"' | grep '"counted":true'
```

## An exclusion

```yaml
spec:
  defaults:
    exclusions:
      - comment: "free-form notes field legitimately contains SQL keywords"
        ruleIds: ["942100", "942190"]
        operations: [createOrder]
        fields: ["/body/notes"]
```

An exclusion needs a mandatory `comment` (logged with every excluded finding) and:

- **what to exclude**: at least one of `ruleIds`, `tags` or `families`;
- **where**: at least one of `operations` (operation ids from the specification), `paths`, or `fields`.

`fields` syntax: `/body/<json-pointer>`, `/query/<name>`, `/headers/<name>`, `/cookies/<name>`, `/path`.
An exclusion of rule id `X` also covers the split rule `X.full` that some translated CRS rules have.

An excluded finding is still written to the audit log (with `excludedBy`) but does not add to the score.

## Other tools, narrowest first

| Tool | When |
|---|---|
| Specify the field in the OpenAPI document with a format, `enum` or an anchored pattern | the field is not free text; the type-aware model stops scanning it ([details](../concepts/positive-model.md#type-aware-scanning)) |
| `exclusions` | a free-text field legitimately triggers a rule |
| `signatures.families` | a whole family is irrelevant (for example `php: false`) |
| `signatures.disabledRules` | a rule is wrong for the whole policy |
| `signatures.blockingParanoia` | keep high-paranoia rules in the log only |
| `inboundThreshold` | last resort; affects everything |

Two built-in defaults already work like exclusions for common browser traffic: the values of well-known vendor
cookies are not scanned, and findings in `text/plain` bodies are logged without a score
([Defaults for browser traffic](../concepts/signatures.md#defaults-for-browser-traffic)). Turn them off with
`signatures.inspectVendorCookies: true` and `signatures.scoreTextPlainBodies: true`.

## Merging

Exclusions concatenate across levels; a Gateway-level exclusion applies to all routes below it. Use `overrides` on
the Gateway only for settings that routes must not change. Keep exclusions in the policy of the team that owns the
API, with a comment that names the reason and ideally a ticket.

## Review

Exclusions only ever reduce protection. Review them like firewall rules: each has an owner, a reason, and is removed
when the cause (an API change, a rule update) is gone. After a CRS update, expect different rule ids and re-check.
