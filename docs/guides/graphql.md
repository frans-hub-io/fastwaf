# GraphQL

FastWAF parses GraphQL requests, limits their depth and cost, and inspects the values of arguments and variables like
any other input.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    protocols:
      graphql:
        paths: [/graphql]
        schemaRef: {name: orders-graphql}
        maxDepth: 10
        maxCost: 5000
        fieldCosts: {Query.search: 50}
        unknownField: block
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafApiSpec
metadata: {name: orders-graphql, namespace: shop}
spec:
  type: graphqlSchema
  document: |
    type Query {
      order(id: ID!): Order
      search(text: String!, first: Int): [Order!]!
    }
    type Order { id: ID! note: String }
```

## Limits

- `maxDepth` (15): nesting of fields, with fragments expanded;
- `maxCost` (10000): every field costs 1 or its value in `fieldCosts`. A list multiplies the cost of what is below it
  by its `first`, `last` or `limit` argument, or by `defaultListSize` (10);
- `maxAliases` (30), `maxBatch` (10 operations in one request) and `maxTokens` (10000).

A request over a limit is refused.

`paths` are compared without case, `;` parameters and a `/` at the end. An entry that ends with `/*` also covers
everything below it.

## Schema

The schema is optional. With it FastWAF knows which fields are lists and reports fields that do not exist
(`unknownField`: `log` or `block`). Store it in a `FastWafApiSpec` of type `graphqlSchema`; a schema that does not fit as
text goes into `gzip`. After a schema change, apply the object again.

Introspection is refused unless `introspection: true`. A request that names a stored query only by its hash is refused
unless `persistedQueries: true`, because FastWAF cannot inspect the text of such a query.
