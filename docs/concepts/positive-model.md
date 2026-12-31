# Positive model from OpenAPI

Signatures look for known bad patterns. The positive model does the opposite: it describes what is valid and
rejects the rest. FastWAF compiles your OpenAPI specifications into that description.

## Inputs

- Swagger 2.0, OpenAPI 3.0.x and 3.1.x, as YAML or JSON.
- Several specifications per policy (up to 16); sources are a
  [`FastWafApiSpec`](../reference/configuration-objects.md#fastwafapispec) object (text up to 1 MiB, or gzip), an inline document (up to 256 KiB) or a file under the controller's spec root (for large documents).
  URL, Git and OCI sources, with refresh, pinning and signatures, are Enterprise features: see
  [Remote specification sources](remote-sources.md).
- An optional `sha256` pins the document you expect.
- Local `$ref` only. Remote references are not fetched.

Import limits protect the controller: a document up to 8 MiB after decompression, nesting depth 64, a bounded
number of nodes, YAML aliases and operations. Patterns that use look-around or back-references cannot be
compiled to a linear matcher; the constraint is dropped with a warning (in `Strict` mode it is an error).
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

| Violation class | `Monitor` | `EnforceKnown` | `Strict` |
|---|---|---|---|
| `undefinedEndpoint` (path not declared) | log | not a violation; signatures still run | scored (default 5) |
| `undefinedEndpoint` (path declared, method not) | log | log only (score 0) | scored (5) |
| `undefinedParameter` (query parameter not declared, or a body on an operation that declares none) | log | log only (score 0) | scored (5) |
| `typeMismatch`, `requiredMissing`, `bodySchema`, `contentType`, `authMissing` | log | scored (5) | scored (5) |

- **`Monitor`**: nothing is blocked. Every would-be block is logged as `action: log` with `wouldBe: block`.
  Use it to introduce a policy.
- **`EnforceKnown`** (default): requests to operations the specification describes are validated and
  blocked when they violate it; requests to unknown endpoints are not blocked by the model (they still go through
  signatures). Good when the specification does not yet cover every route.
- **`Strict`**: everything must match the specification; unknown endpoints, undeclared methods, undeclared query
  parameters and undeclared bodies are violations, and normalization is strict.

### Paths written in another way

Many servers answer `/Orders/` or `/orders.json` like `/orders`. In `EnforceKnown` and `Monitor`, a request whose exact
path is not declared is therefore compared with the declared paths once more, without regard to:

- upper and lower case, also in the base path;
- one `/` at the end;
- `;` parameters of the segments (`/orders;v=1`);
- a suffix of the last segment: `.json`, `.xml`, `.yaml`, `.yml` or `.csv`, and for methods other than `GET` and `HEAD`
  every suffix of up to eight letters and digits.

When a declared path with the method of the request matches, the request is validated as that operation: a wrong parameter
or body counts as for the declared path, and the rate limit of the operation applies. Path parameters keep the case the client sent. The audit log names the operation
in `operationId` and has a finding of the class `undefinedEndpoint` with the keyword `loosePath`, score 0 and the declared
path in `field`. Such a match only adds checks. What the document relaxes for the operation (`x-fastwaf-mode: monitor`,
`x-fastwaf-skip-signatures`, a larger `x-fastwaf-max-body`, a body with `format: binary`) and exclusions that name the
operation do not apply. If your server treats these paths as different resources, declare them: a declared path always
comes first.

In `Strict`, and when `openapi.violations` gives `undefinedEndpoint` the action `Block`, there is no second comparison: such
a path is not declared and is refused.

### Methods and bodies that are not declared

- **A declared path with a method that is not declared.** `EnforceKnown` lets the request pass and records a finding of
  the class `undefinedEndpoint` with the keyword `method`, score 0 and the declared path in `field`. `Strict` refuses it.
  `HEAD` and a CORS preflight (`OPTIONS` with `Access-Control-Request-Method`) are not recorded in `EnforceKnown`; in
  `Strict`, declare these operations or let the gateway answer preflights.
- **A body on an operation without `requestBody`.** `EnforceKnown` records a finding of the class `undefinedParameter` with
  the keyword `requestBody` and score 0, and signatures inspect the body as usual. `Strict` refuses the request. A body
  of zero bytes is no body. A `requestBody` that FastWAF cannot read (without `content`, or with a `$ref` that does
  not resolve) counts as declared, with any content.

With the action `Block` for `undefinedParameter` an undeclared body is refused in every mode that blocks.

To refuse undeclared methods on declared paths without `Strict`, use a [static rule](pipeline.md) with the action
`Block`, or give `undefinedEndpoint` the action `Block`, which also refuses every undeclared path.

### Repeated parameters

A declared query or cookie parameter that is not an exploded array and appears more than once is a `typeMismatch`
(`duplicateParameter`). Every value of a repeated cookie is validated against the schema and scanned by signatures.

Undeclared headers and cookies are never violations. Undeclared body properties follow the schema's
`additionalProperties`. Violation scores are tunable per class with `openapi.violations` (0 to 1000,
default 5, which equals the default threshold).

### What counts as an integer

`type: integer` follows JSON Schema: the value counts, not its spelling. `5`, `-5`, `5.0`, `5e0`, `1e3` and `10e-1` are
integers, and so is a number with any count of digits; `5.5` and `15e-1` are not. A number with an exponent that is too
large for a 64-bit floating-point number (`1e400`) is not an integer. The same holds for parameters. In JSON the grammar of
JSON comes first: `+5`, `05` and `0x5` are invalid there, and in a parameter they are not integers. Give integers a
`minimum` and a `maximum`: a number without them can be larger than your application can store.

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

## Per-class actions

`openapi.violations` sets an action per violation class and overrides the mode's treatment of that class:

| `action` | Effect |
|---|---|
| `Score` (default) | the violation adds `score` points (0 to 1000, default per class) where the mode counts the class |
| `Block` | a violation of the class blocks the request on its own, whatever its score, also where the mode would not count it (for example `undefinedEndpoint` in `EnforceKnown`); the audit detail is `openapi.violationAction` |
| `Log` | the violation is logged with score 0 and never contributes to a block |
| `Ignore` | the violation is not recorded |

Classes not listed keep the behaviour of the table above. In `Monitor` mode nothing is blocked: a `Block` action is
logged as `wouldBe: block`. The keys are the class names of the table; anything else is rejected by the API server.

```yaml
openapi:
  violations:
    undefinedEndpoint: {action: Block}   # EnforceKnown, but unknown endpoints are refused
    undefinedParameter: {action: Log}
    bodySchema: {score: 9}
    authMissing: {action: Ignore}        # credentials are checked by the gateway
```

Actions and scores merge field by field across policy levels. The data plane of both editions honours them;
the controller accepts them only with the license feature, and after expiry keeps the accepted actions frozen.

An action decides a class whatever the mode and the scores say. A Gateway owner who enforces a mode or scores in
`overrides` should also pin the action of every class in
`overrides.openapi.violations`; otherwise a route policy's `defaults` can set a class to `Log` or `Ignore` and
that class stops counting on its routes, with no finding left for `Ignore`. See [Policy merging](merging.md).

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

## Writing a specification WAF-ready

FastWAF validates what the specification says, so a specification that is only approximately true produces violations on
legitimate traffic. These are the points that caused false violations when FastWAF checked a real application's traffic
against its own OpenAPI document; each is something the specification should state the way the client really behaves.
Introduce a policy in `Monitor` mode and read the `openapi` findings in the [audit log](../reference/audit-log.md)
before you move to `EnforceKnown`.

- **Declare the media types that clients really send**, including `application/x-ndjson` for line-delimited JSON and
  `*/*` or a range such as `image/*` for uploads of any type. A request whose `Content-Type` matches no declared type of
  the operation is a `contentType` violation. FastWAF parses `application/json` and `+json` as JSON, form bodies, and
  `multipart/form-data` by the schema (`application/x-amz-json-*` counts as JSON); for every other type, NDJSON included,
  the schema is not applied and signatures inspect the body ([pipeline](pipeline.md#request-bodies)).
- **Describe binary bodies as `type: string` with `format: binary`** under their own media type (`application/octet-stream`,
  `image/png`, `*/*`). For a type without a structural parser the body is then only counted and not scanned by signatures
  ([pipeline](pipeline.md)). Under `application/json` the same schema does not help: the body is parsed as JSON and
  checked against the string schema.
- **Give multipart bodies an object schema with the real part names.** Each part is validated as the property of that name;
  a part that appears more than once is validated as an array, and a file part (one with a `filename`) as a string. A part
  is parsed as JSON when its own `Content-Type` is `application/json` or `+json`, otherwise it is a string, so the
  schema of such a part must be the object, not `type: string` with `contentMediaType`. Add `encoding` entries so that
  the document says which part has which type, but note that FastWAF decides from the part's own header.
- **Use separate schemas for requests and responses.** A schema that serves both and lists response-only fields (a
  server-generated `id`, timestamps, derived fields) in `required` makes every legitimate request lacking them a
  `requiredMissing` or `bodySchema` violation. Mark such fields `readOnly: true`: FastWAF drops the `required` entry of
  a `readOnly` property from the request side. Better still, define a request schema without them.
- **Make security optional where clients probe without credentials.** An operation that the web application calls before
  sign-in (a "who am I" endpoint, for example) should list an empty requirement `{}` next to the real ones, or no
  `security` at all; otherwise each unauthenticated probe is an `authMissing` violation. FastWAF checks only that the
  credential is present, so this does not weaken authentication, which stays with the application.
- **Document every path the clients call**, including health checks, authentication and configuration endpoints, proxy
  or compatibility routes and static assets served on the same host. A path without an operation is an
  `undefinedEndpoint` violation: logged in `Monitor`, scored in `Strict`, and in `EnforceKnown` not a violation (see
  [Modes](#modes)), so only signatures apply to such traffic, unless it is a declared path
  [written in another way](#paths-written-in-another-way). A path under no server in `servers` (or
  `basePath`) is undeclared too.
- **Constrain free-text fields only as far as clients agree.** A `format`, `enum` or anchored `pattern` also tells
  [type-aware scanning](#type-aware-scanning) that the field cannot carry attack text; leave unconstrained only what is
  really free text.

## Reading the status

```yaml
status:
  openapi:
    - {name: orders, digest: "sha256:...", version: "3.1.0", operations: 42, warnings: 1}
  warnings:
    - "spec.patternRejected: orders /components/schemas/Sku/pattern (look-around)"
```

## Known limits

- **Keywords that are not enforced.** In OpenAPI 3.1 documents, `if`/`then`/`else`, `dependentSchemas`,
  `dependentRequired`, `unevaluatedProperties`, `unevaluatedItems`, `contains`, `minContains`, `maxContains`, `$dynamicRef`
  and `$recursiveRef` are not evaluated; the schema is imported without them and `status.warnings` carries
  `spec.unsupported` ("keywords not enforced: ...") with the location. A request is never rejected on their account.
  Also not applied: `patternProperties` and `const` in OpenAPI 3.0 documents, and patterns that need look-around or
  back-references (see [Inputs](#inputs)). Changes to this list are in the [release notes](../release-notes.md).
- **OpenAPI violations cannot be excluded.** [Exclusions](../operations/tuning-exclusions.md) remove findings of rules
  by rule id or family; a violation has no rule id, so no exclusion applies to it. To relax a violation, lower its score
  with a lower `score` in `openapi.violations`, set `x-fastwaf-mode` on the operation, or set the class
  with `Log` or `Ignore`; or correct the specification.
- **Line-delimited JSON is not validated.** An `application/x-ndjson` body is matched against the declared media
  types, but its lines are not validated against a schema. Signatures inspect the members of each line.
- **Only the request side is checked by default.** The field `responseInspection.validation` compares responses
  with the same document, see [Response inspection](../guides/response-inspection.md).
- **Presence, not validity, of credentials.** `authMissing` means the header, query parameter or cookie that a security
  scheme names is absent; tokens are not verified.
- **Remote and non-local `$ref` are not fetched** ([Inputs](#inputs)).
