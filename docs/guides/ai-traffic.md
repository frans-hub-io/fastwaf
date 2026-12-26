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
          methods: [initialize, ping, "notifications/*", "tools/*"]
          tools: ["orders_*"]
        llm:
          paths: [/v1/chat/completions]
          models: ["small-*"]
          maxOutputTokens: 4096
        promptInjection: {action: count}
```

`paths` are compared without case, `;` parameters and a `/` at the end. An entry that ends with `/*` also covers
everything below it.

## MCP

`methods` and `tools` are lists of allowed names; an entry that ends with `*` is a prefix. Without a list every name is
allowed. `maxBodyBytes` (1Mi), `maxBatch` (20) and `maxArgumentBytes` (256Ki, the arguments of one tool call) limit the
size.

## LLM APIs

The body must be JSON in the common chat, messages or completion form. `models` lists the allowed models.
`maxBodyBytes` (4Mi), `maxMessages` (1000), `maxPromptChars` (1000000) and `maxOutputTokens` (no limit) limit the size.
`maxOutputTokens` counts for all answers a request asks for together (`n`, `best_of`).

## Prompt injection

`promptInjection` looks for typical phrases in tool arguments and prompts. `count` (default) records a finding,
`score` adds `score` points to the anomaly score, `ignore` turns it off. These are signals, not proof: watch the findings
of your own traffic before you use `score`, and keep the checks of your application.
