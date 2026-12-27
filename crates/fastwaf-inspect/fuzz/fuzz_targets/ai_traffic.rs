//! MCP and LLM request bodies through the engine, without panics.

#![no_main]

use std::sync::{Arc, LazyLock};

use fastwaf_core::PluginRegistry;
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::plugins::{
    AiTrafficIr, ClaimConditionIr, ClaimTestIr, LlmIr, McpIr, PromptInjectionIr, ToolRuleIr, ids,
};
use fastwaf_testkit::{object, policy, request};
use libfuzzer_sys::fuzz_target;

static POLICY: LazyLock<Arc<CompiledPolicy>> = LazyLock::new(|| {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::traffic::register(&mut r);
    let ir = AiTrafficIr {
        mcp: Some(McpIr {
            paths: vec!["/mcp".into()],
            methods: vec!["initialize".into(), "tools/*".into()],
            tools: vec!["search".into(), "docs_*".into()],
            max_body_bytes: 65_536,
            max_batch: 8,
            max_argument_bytes: 4096,
            min_version: "2025-06-18".into(),
            tool_rules: vec![ToolRuleIr {
                name: "docs".into(),
                tools: vec!["docs_*".into()],
                require: vec![ClaimConditionIr {
                    claim: "scope".into(),
                    is: ClaimTestIr::AnyOf(vec!["docs".into()]),
                }],
            }],
        }),
        llm: Some(LlmIr {
            paths: vec!["/v1/chat/completions".into()],
            models: vec!["small-*".into()],
            max_body_bytes: 65_536,
            max_messages: 16,
            max_prompt_chars: 8192,
            max_output_tokens: 1000,
        }),
        prompt_injection: PromptInjectionIr::Count,
    };
    policy(&r, vec![object(ids::AI_TRAFFIC, &ir)], |_| {})
});

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let path = if selector & 1 == 0 {
        "/mcp"
    } else {
        "/v1/chat/completions"
    };
    let head = [
        ("content-type", "application/json"),
        ("mcp-protocol-version", "2025-06-18"),
    ];
    let _ = request(&POLICY, "POST", path, &head, Some(body));
});
