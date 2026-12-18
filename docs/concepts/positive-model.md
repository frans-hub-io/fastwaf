# Positive model from OpenAPI

Signatures look for known bad patterns. The positive model does the opposite: it describes what is valid and
rejects the rest. FastWAF compiles your OpenAPI specifications into that description.

## Inputs

- Swagger 2.0, OpenAPI 3.0.x and 3.1.x, as YAML or JSON.
- Several specifications per policy (up to 16); sources are a ConfigMap (up to 1 MiB, gzip allowed in `binaryData`),
  an inline document (up to 256 KiB) or a file under the controller's spec root (for large documents).
  URL, Git and OCI sources, with refresh, pinning and signatures, are Enterprise features: see
  [Remote specification sources](remote-sources.md).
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
  `additionalProperties`, `propertyNames`, limits, duplicate keys rejected); form and multipart bodies are parsed;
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
default 5, which equals the default threshold).

### `propertyNames`

`propertyNames` (OpenAPI 3.1) is enforced: every member name of the object must satisfy the schema. The string
keywords `type`, `minLength`, `maxLength`, `pattern`, `format`, `enum` and `const` are checked, and `allOf`, `anyOf`,
`oneOf` and `not` over them. A name that fails is a `bodySchema` violation with the keyword `propertyNames` and the
pointer of the member (`/fields/Bad-Name`). The names stay in the free-text set and are still scanned by signatures:
a pattern on names does not switch scanning off. A `propertyNames` schema that nests deeper than 32 levels or needs
more than 256 evaluations for one name is not decided and accepts the name. `propertyNames` is ignored in
OpenAPI 3.0 documents, as before.

### When `oneOf` or `anyOf` fails

A body that matches no branch (or, for `oneOf`, more than one) is reported with the keyword `oneOf` or `anyOf` at the
value, as before. When no branch matched, the violations of the closest failing branch follow, each with the pointer
of its field (`/owner/id`, `/size`): the branch with the fewest violations, where a branch that fails on its
`discriminator` property ranks after every branch that does not, and a tie goes to the branch declared first. Both
kinds of finding belong to the `bodySchema` class, which is scored once per request, so the score does not change.
At most 16 violations of a branch are kept for the report; the total count is exact.

### Opaque binary bodies

A request body whose media type is matched by a declared `*/*` (or another wildcard range) or
`application/octet-stream` entry whose schema is `type: string, format: binary` is opaque: FastWAF does not parse it,
whatever `Content-Type` the client sent (a JSON file uploaded as `application/json`, a multipart or form body, NDJSON),
does not validate it against the string schema and does not scan its bytes with signatures. The body limit,
`Content-Encoding` handling and the other request checks still apply. A body that matches an entry for its own type (`application/json` with a schema) is parsed and
validated as before.

The trade-off: for such an operation the bytes are not looked at at all. A client that sends a JSON, XML or script
payload to a binary upload endpoint is not detected by signatures there, which is the point of declaring the body
binary, but anything that later reads the stored file as JSON, XML or HTML sees content FastWAF did not inspect.
Declare `format: binary` only on endpoints that store or forward bytes, give such operations `x-fastwaf-max-body`,
and keep a narrower entry (`application/json` with its schema) for endpoints that also accept structured input.
Multipart bodies matched this way are not parsed either, so their part names, file names and part headers are not
inspected.

## Per-class actions (Enterprise)

`openapi.violationActions` sets an action per violation class and overrides the mode's treatment of that class
(feature `openapi.violationActions`):

| Action | Effect |
|---|---|
| `block` | a violation of the class blocks the request on its own, whatever its score, also where the mode would not count it (for example `undefinedEndpoint` in `enforce-known`); the audit detail is `openapi.violationAction` |
| `log` | the violation is logged with score 0 and never contributes to a block |
| `ignore` | the violation is not recorded |

Classes not listed keep the behaviour of the table above. In `monitor` mode nothing is blocked: a `block` action is
logged as `wouldBe: block`. The keys are the class names of the table; anything else is rejected by the API server.

```yaml
openapi:
  violationActions:
    undefinedEndpoint: block    # enforce-known, but unknown endpoints are refused
    undefinedParameter: log
    authMissing: ignore         # credentials are checked by the gateway
```

Actions merge key by key across policy levels, like `violationScores`. The data plane of both editions honours them;
the controller accepts them only with the license feature, and after expiry keeps the accepted actions frozen.

An action decides a class whatever the mode and the scores say. A Gateway owner who enforces a mode or scores in
`overrides` (for example `mode: strict` with `violationScores`) should also pin the action of every class in
`overrides.openapi.violationActions`; otherwise a route policy's `defaults` can set a class to `log` or `ignore` and
that class stops counting on its routes, with no finding left for `ignore`. See [Policy merging](merging.md).

## Type-aware scanning

With `signatures.typeAware: true` (default), a string field is **not** scanned by signatures when the schema proves
it cannot carry free text: it has `enum` or `const`, a `format` in {`uuid`, `date`, `date-time`, `time`, `duration`,
`int32`, `int64`, `ipv4`, `ipv6`, `byte`}, or a pattern anchored at both ends that allows only
`[A-Za-z0-9_.:+-]`. Numbers, integers and booleans are never scanned. Strings without such constraints, values
under `additionalProperties`, undeclared fields and fields with an empty schema are scanned.

This removes most false positives from identifiers and dates while keeping scanning on free-text fields.

## Vendor extensions

Operations, parameters and schemas can carry `x-fastwaf-*` extensions: `x-fastwaf-mode`, `x-fastwaf-max-body` and
`x-fastwaf-rate-limit` per operation, `x-fastwaf-skip-signatures` and `x-fastwaf-sensitive` per operation or per
value. For example `x-fastwaf-skip-signatures: true` on a property turns signatures off for that value while schema
validation still applies; the number of such places is reported as a warning. Use it sparingly: it removes
protection. See [OpenAPI extensions](../reference/openapi-extensions.md) for every extension and its JSON Schema.

## Reading the status

```yaml
status:
  openapi:
    - {name: orders, digest: "sha256:...", version: "3.1.0", operations: 42, warnings: 1}
  warnings:
    - "spec.patternRejected: orders /components/schemas/Sku/pattern (look-around)"
```
