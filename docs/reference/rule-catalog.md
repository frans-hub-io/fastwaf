# Rule catalog

The rule catalog, `rules/catalog.json`, describes every rule FastWAF ships in one card per rule id: the OWASP CRS rule
set, the built-in rule set, the CVE rule packs, and fixed entries for OpenAPI violation classes and hard rules. A card
holds what the rule set says about the rule (title, family, severity, paranoia level, tags, targets, transforms,
operator and pattern), where it comes from (the FastWAF rule file and line, the upstream CRS file and line), how the
translation relates to upstream CRS, the advisories of a virtual patch, and plain-language text: what the rule
detects, why it matters, typical false positives and how to tune it, with `FastWafPolicy` snippets.

The console's event detail shows these cards next to each finding. The catalog is public data and is versioned with
the rule sets.

## Where it comes from

`fastwaf-crs catalog` generates the file from the committed inputs under `rules/`:

| Input | What it gives |
|---|---|
| `crs/v4.31.0/request-*.yaml` | the translated CRS rules: message, family, severity, paranoia, tags, targets, transforms, operator |
| `crs/v4.31.0/testoverride.yaml` | the translation status: rules translated with a semantic difference, and the differences |
| `crs/v4.31.0/upstream.yaml` | written by `fastwaf-crs transpile`: the CRS file and line of every rule and notes on how the native form expresses it (a chain written as `allOf`, a phrase list read from a CRS data file, an operator written as a regex) |
| `builtin/*.yaml` | the built-in rule set |
| `cve/*.yaml` | the CVE rule packs: advisories, affected versions, review date, stage and scope |
| `catalog/families.yaml` | curated text per family, used when a rule has no text of its own, and the OWASP Top 10 mapping of the `attack-*` tags |
| `catalog/rules.yaml` | curated text per rule id, and the fixed entries for OpenAPI violation classes and hard rules |

```sh
cargo run -p fastwaf-crs -- catalog            # writes rules/catalog.json
cargo run -p fastwaf-crs -- catalog --check    # fails when the file is out of date
```

Generation is deterministic and fails when the inputs disagree: curated text for a rule id or family that no rule set
has, a rule whose family has no curated text, a pack rule without curated text of its own, an advisory id without a
known link, a rule without an upstream line, or a malformed link. A test regenerates the catalog and fails when the
committed file differs, so a rule change that forgets the catalog does not pass CI.

## Format

```json
{
  "schema": 1,
  "generatedBy": "fastwaf-crs catalog",
  "ruleSets": [{"name": "crs", "version": "4.31.0-fw.4", "kind": "crs", "source": "...", "upstream": {...}}],
  "rules": [{"id": "942290", "kind": "crs", "title": "Finds basic MongoDB SQL injection attempts", ...}]
}
```

Each rule set and each card is written on one line, so a changed rule is a one-line diff. `ruleSets[].name` is the
name events carry in `ruleSets` (`crs`, `fastwaf-base`, `cve/<pack>`).

| Card field | Meaning |
|---|---|
| `id` | rule id; `rateLimits.*` and `staticRules.*` stand for every `rateLimits.<name>` and `staticRules.<name>` |
| `kind` | `crs`, `builtin`, `virtualPatch`, `openapi` or `hard` |
| `title` | CRS message or rule description |
| `family`, `severity`, `score`, `paranoia` | from the rule; `score` is the anomaly score of the severity |
| `tags`, `owasp`, `capec`, `otherTags` | every tag; OWASP Top 10 2021 categories mapped from the `attack-*` tags; CAPEC ids from the `capec/1000/...` tag, most specific last; the remaining tags |
| `summary`, `danger`, `falsePositives`, `tuning` | what it detects, why it matters, typical false positives, how to tune |
| `snippets` | `FastWafPolicy` fragments (`label`, `yaml`): the narrowest exclusion first, then family-wide options, keeping rules above paranoia level 1 in the log only, and disabling the rule as the last resort; for pack rules `virtualPatchOverrides.disabledRules` |
| `curated` | `rule` (text written for this rule), `family` (the family text) or `fixed` |
| `operator` | native operator: `rx`, `pm`, `contains`, `beginsWith`, `endsWith`, `eq`, `detect`, `ipMatch`, `lengthGt`, `allOf` (OpenAPI cards: `schema`) |
| `pattern`, `value`, `phrases`, `detector`, `allOf` | the operator's argument: the regex as shipped, a literal or number, a phrase list's size and first entries, the detector, or the `allOf` elements |
| `engine` | `backtrack` for a rule on the backtracking engine |
| `targets`, `transforms` | native targets and transforms in order |
| `source` | `ruleSet`, `version`, `file` and `line` in this repository, `url`; for CRS rules `upstream` (`file`, `line`), `upstreamUrl` at the pinned CRS tag, and `translation` |
| `source.translation` | `status` `exact` or `differs` (from `testoverride.yaml`), `differences` (`code`, `detail`), `notes` (how the native form expresses the CRS rule), and `detail` (both in one sentence list) |
| `docs` | documentation links |
| `cve` | pack rules: `advisories` (`id`, `url`: CVE ids link to NVD, GHSA ids to GitHub, Drupal SA-CORE ids to drupal.org), `affects`, `product`, `pack`, `packVersion`, `reviewBy`, `stage`, `scope` |

The console computes per request what the file cannot hold, such as whether a review date has passed.

A split CRS rule `X.full` has its own card; curated text for `X` covers both.

## How the console gets it

- The file is compiled into the binary: `fastwaf_rules::catalog::RULE_CATALOG_JSON`, with
  `RuleCatalog::embedded()` to parse it once and `RuleCatalog::lookup(ids)` to answer
  `GET /api/v1/rules?ids=` (cards in request order, unknown ids listed separately).
- The signed rule pack release (`fastwaf-rules-<version>.tar.gz`, see
  [Releases](../operations/releases.md#rule-pack-releases)) carries `catalog.json` next to the packs, so a console can
  show cards for packs newer than its own build.

## Writing curated text

Curated text is English, describes what the rule's pattern actually matches (check examples against the pattern),
and names false positives seen on legitimate traffic, such as the expected CRS false positives of the product
corpora. Every family has an entry; per-rule entries refine it field by field (a rule entry without `danger` keeps
the family's). Every pack rule needs its own entry. Snippets use placeholders in angle brackets (`<operationId>`)
and example ranges from the documentation address blocks.
