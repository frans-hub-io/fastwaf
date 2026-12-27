# MCP and LLM traffic

FastWAF understands requests to Model Context Protocol (MCP) servers and to LLM APIs. It can limit which methods, tools
and models a client may use, and how large a request may be.

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    protocols:
      ai:
        mcp:
          paths: [/mcp]
          methods: [server/discover, initialize, ping, "notifications/*", "tools/*"]
          tools: ["orders_*"]
        llm:
          paths: [/v1/chat/completions]
          models: ["small-*"]
          maxOutputTokens: 4096
        promptInjection: {action: count}
```

`paths` are compared without case, `;` parameters and a `/` at the end. An entry that ends with `/*` also covers
everything below it. A body at these paths must be read whole: one that is too large, or compressed when `decompression` is
`passThrough`, is refused, also with `oversizeAction: allowUninspected`.

## MCP

`methods` and `tools` are lists of allowed names; an entry that ends with `*` is a prefix. Without a list every name is
allowed. `maxBodyBytes` (1Mi), `maxBatch` (20) and `maxArgumentBytes` (256Ki, the arguments of one tool call) limit the
size.

### Protocol headers

Since version 2026-07-28 of the protocol every request repeats its version, method and tool, prompt or resource name in the
headers `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`, so that gateways can route by them. FastWAF compares them with the
body and answers 400 when they differ, when a header is there twice, or when a request of this version lacks one. Requests
of older versions need no headers, but headers that they do have must be right. Batches are refused from version 2025-06-18 on.

`minProtocolVersion: "2026-07-28"` refuses requests of older versions. FastWAF does not know the schemas of your tools, so
it does not check `Mcp-Param-*` headers.

### Tools for some callers

`toolRules` gives tools only to callers whose token has certain claims:

```yaml
spec:
  defaults:
    callerIdentity:
      jwt:
        issuers:
          - issuer: https://id.example.com
            audiences: ["https://mcp.example.com"]
            jwks: {url: "https://id.example.com/.well-known/jwks.json"}
    protocols:
      ai:
        mcp:
          minProtocolVersion: "2026-07-28"
          toolRules:
            - name: refunds
              tools: ["orders_refund*"]
              require:
                - {claim: scope, values: ["orders:refund"]}
```

Every rule for a tool must be satisfied; tools without a rule are open to all callers that `tools` allows. A call without a
valid token is answered with 401, one without the claims with 403. The rules do not change the answer to `tools/list`: a
client still sees the names of tools it may not call. A static rule with `allow` turns the checks of MCP and LLM traffic off,
so do not write one for these paths. See [Access to own data](access-control.md) for `callerIdentity`.

## LLM APIs

The body must be JSON in the common chat, messages or completion form. `models` lists the allowed models.
`maxBodyBytes` (4Mi), `maxMessages` (1000), `maxPromptChars` (1000000) and `maxOutputTokens` (no limit) limit the size.
`maxOutputTokens` counts for all answers a request asks for together (`n`, `best_of`).

### Token budgets

`tokenBudgets` limits how many tokens a caller uses in a period:

```yaml
spec:
  defaults:
    protocols:
      ai:
        llm:
          paths: [/v1/chat/completions]
          tokenBudgets:
            - {name: per-user, key: claim, claim: sub, tokens: 200000, period: 24h}
            - {name: per-key, key: header, header: X-Api-Key, tokens: 5000000, period: 744h, action: log}
```

`key` is `claim` (of the token that `callerIdentity` verifies), `header` or `clientIP`. A request without the claim or header
counts for its client address. FastWAF does not check whether an API key is valid; it counts only answers with a 2xx status. A
request that sends the header more than once is refused with 403.

The usage comes from the answer: `usage` or `usageMetadata` in the common formats, also in event streams. Prompt and answer
count together, cached prompt tokens included. When an answer does not tell its usage, FastWAF estimates it from the size of the
request and the number of events or the size of the answer. To get exact numbers from a stream, let clients ask for them,
with OpenAI-compatible APIs by `stream_options: {"include_usage": true}`.

A caller without budget gets 429 with `Retry-After`. The request that uses up a budget is still answered, and so are requests
that run at the same time; add a [rate limit](../reference/fastwafpolicy.md) against many parallel requests. Periods count
from 1970-01-01 UTC: `1h` begins at full hours, `24h` at midnight UTC.

Every pod counts on its own and starts at zero after a restart. With `distributed: true` (Enterprise) all pods count together in
the [shared store](shared-rate-limits.md). Budgets need a gateway that passes responses to FastWAF, so they do not work with
Traefik.

## Prompt injection

`promptInjection` looks for typical phrases in tool arguments and prompts. `count` (default) records a finding,
`score` adds `score` points to the anomaly score, `ignore` turns it off. These are signals, not proof: watch the findings
of your own traffic before you use `score`, and keep the checks of your application.
