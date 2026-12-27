# Path patterns

Every field of a policy that names paths of requests reads them in the same way:

| Pattern | Covers | Does not cover |
|---|---|---|
| `/orders` | `/orders` | `/orders/7` |
| `/orders/{id}` | `/orders/7` | `/orders`, `/orders/7/notes` |
| `/orders/*` | `/orders`, `/orders/7`, `/orders/7/notes` | `/orders-archive` |
| `/orders/{id}/notes/*` | `/orders/7/notes`, `/orders/7/notes/1` | `/orders/7` |
| `/*` | every path | |

`{name}` stands for one segment that is not empty. `*` is only allowed as `/*` at the end. A pattern has no query.
A policy with any other form is refused.

FastWAF compares the [normalized](pipeline.md#normalization) path. A field that turns a protection on or restricts
clients ignores letter case and a slash at the end, and covers every way in which servers may read the path. A field
that relaxes a protection (`exclusions`, `csrf.exemptPaths`, the action `Allow` of `botProtection`) covers only the
exact path.

`staticRules[].match.paths` has the form of the Gateway API instead: a `type` (`Exact`, `PathPrefix` or
`RegularExpression`) and a `value`.
