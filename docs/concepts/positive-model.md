# Positive model from OpenAPI

Signatures look for known bad patterns. The positive model does the opposite: it describes what is valid and
rejects the rest. FastWAF compiles your OpenAPI specifications into that description.

## Inputs

- Swagger 2.0, OpenAPI 3.0.x and 3.1.x, as YAML or JSON.
- Several specifications per policy (up to 16); sources are a ConfigMap (up to 1 MiB, gzip allowed in `binaryData`),
  an inline document (up to 256 KiB) or a file under the controller's spec root (for large documents).
  URL, Git and OCI sources are Enterprise features, see [Editions](../editions.md).
- An optional `sha256` pins the document you expect.
- Local `$ref` only. Remote references are not fetched.

Import limits protect the controller: a document up to 8 MiB after decompression, nesting depth 64, a bounded
number of nodes, YAML aliases and operations. Patterns that use look-around or back-references cannot be
compiled to a linear matcher; the constraint is dropped with a warning (in `strict` mode it is an error).
Warnings appear in `status.warnings`.

## What is checked

- the **route**: method and path template, including the `servers` of the specification (`basePath` overrides
  the base; `matchHosts` also compares the host);
- **parameters** in path, query, header and cookie: required, type, format, enum, length, pattern, style and explode;
- the **request body**: media type, and for JSON a streaming validation against the schema (types, required,
  `additionalProperties`, limits, duplicate keys rejected); form and multipart bodies are parsed;
- **security presence**: the request carries a credential in a place a security scheme requires. FastWAF checks
  presence only; it does not verify tokens.

## Modes

| Violation class | `monitor` | `enforce-known` | `strict` |
|---|---|---|---|
| `undefinedEndpoint` (no operation matched) | log | not a violation; signatures still run | scored (default 5) |
| `undefinedParameter` (query parameter not declared) | log | log only (score 0) | scored (5) |
| `typeMismatch`, `requiredMissing`, `bodySchema`, `contentType`, `authMissing` | log | scored (5) | scored (5) |

- **`monitor`**: nothing is blocked. Every would-be block is logged as `action: log` with `wouldBe: block`.
  Use it to introduce a policy.
- **`enforce-known`** (default): requests to operations the specification describes are validated and
  blocked when they violate it; requests to unknown endpoints are not blocked by the model (they still go through
  signatures). Good when the specification does not yet cover every route.
- **`strict`**: everything must match the specification; unknown endpoints and undeclared query parameters
  are violations, and normalization is strict.

A declared query or cookie parameter that is not an exploded array and appears more than once is a `typeMismatch`
(`duplicateParameter`). Every value of a repeated cookie is validated against the schema and scanned by signatures.

Undeclared headers and cookies are never violations. Undeclared body properties follow the schema's
`additionalProperties`. Violation scores are tunable per class with `openapi.violationScores` (0 to 1000,
default 5, which equals the default threshold). Per-class actions (`violationActions`) are an Enterprise feature.

## Type-aware scanning

With `signatures.typeAware: true` (default), a string field is **not** scanned by signatures when the schema proves
it cannot carry free text: it has `enum` or `const`, a `format` in {`uuid`, `date`, `date-time`, `time`, `duration`,
`int32`, `int64`, `ipv4`, `ipv6`, `byte`}, or a pattern anchored at both ends that allows only
`[A-Za-z0-9_.:+-]`. Numbers, integers and booleans are never scanned. Strings without such constraints, values
under `additionalProperties`, undeclared fields and fields with an empty schema are scanned.

This removes most false positives from identifiers and dates while keeping scanning on free-text fields.

## Vendor extensions

Operations and properties can carry `x-fastwaf-*` extensions; for example `x-fastwaf-skip-signatures: true`
disables scanning at that place (the number of such places is reported as a warning). Use sparingly: it removes
protection.

## Reading the status

```yaml
status:
  openapi:
    - {name: orders, digest: "sha256:...", version: "3.1.0", operations: 42, warnings: 1}
  warnings:
    - "spec.patternRejected: orders /components/schemas/Sku/pattern (look-around)"
```
