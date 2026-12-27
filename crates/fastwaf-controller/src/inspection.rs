//! Merged settings → objects of the inspection plugins ([`fastwaf_ir::plugins`]):
//! `responseInspection`, `rateLimits[].identity`, `protocols`, `ipReputation`, `geo` and
//! `ddosProtection`.
//!
//! A block that lacks a setting it needs (a policy of a Gateway may have to supply it) gives no
//! object and a `policy.featureInactive` warning; a wrong value is an error.

use std::collections::BTreeMap;

use fastwaf_core::Diagnostic;
use fastwaf_core::diag::codes;
use fastwaf_ir::plugins::{
    AccessControlIr, AccessRuleIr, AdaptiveIr, AiTrafficIr, ApiDiscoveryIr, ApiKeyIr, BotActionIr,
    BotProtectionIr, BotRuleIr, BotSign, BudgetIr, BudgetKeyIr, CheckAction, ClaimConditionIr,
    ClaimTestIr, CsrfIr, DlpActionIr, DlpDetectIr, DlpIr, DlpRuleIr, EnumerationIr, FileScanIr,
    GeoIr, GeoRuleIr, GraphQlIr, GrpcIr, IdentityKeyIr, IpReputationIr, IpSetIr, JwtClaimIr,
    LeakActionIr, LeaksIr, LlmBudgetIr, LlmIr, LoginEndpointIr, LoginLimitIr, LoginProtectionIr,
    McpIr, PageScriptIr, PageScriptsIr, PromptInjectionIr, RateLimitIdentityIr, ReputationActionIr,
    ResponseModelIr, ResponseValidationIr, SecurityHeadersIr, SignatureEncodingIr, SignatureHashIr,
    TlsFingerprintIr, TlsFingerprintRuleIr, TokenIr, ToolRuleIr, WebSocketIr, WebhookIr,
    WebhookSignatureIr, WebhooksIr, ids,
};
use fastwaf_ir::{ExtensionIr, OversizeAction, PolicyIr, ResponseBodyMode, ResponseIr};
use serde_json::Value;

use crate::config::GeoDatabases;
use crate::crd::{
    AccessControlSpec, AiTrafficSpec, BlockOrLog, BotActionKind, BotProtectionSpec, BotSignSpec,
    BudgetKeySpec, CallerIdentitySpec, CheckActionSpec, ClaimConditionSpec, ClaimValuesSpec,
    CsrfSpec, DdosModeSpec, DlpActionSpec, DlpDetectSpec, DlpRuleSpec, DlpSpec, FileScanSpec,
    FrameOptions, GeoSpec, GraphQlSpec, GrpcSpec, IpReputationSpec, JwksSpec, LeakActionSpec,
    LlmSpec, LoginLimitSpec, LoginProtectionSpec, OversizeActionSpec, PageScriptsSpec,
    PolicySettings, PromptInjectionActionSpec, ReputationActionKind, ResponseBodyModeSpec,
    ResponseInspectionSpec, ResponseValidationSpec, SecurityHeadersSpec, SignatureEncodingSpec,
    SignatureHashSpec, TlsFingerprintSpec, WebSocketSpec, WebhookSenderSpec, WebhookSpec,
    WebhooksSpec,
};
use crate::lower::{Ctx, bad};

/// Most public keys of one `jwks`.
const MAX_KEYS: usize = 32;

/// Where [`Documents::keys`] has the keys of `callerIdentity`; no name of a limit.
pub const CALLER_KEYS: &str = "/callerIdentity";

fn llm_paths() -> Vec<String> {
    ["/v1/chat/completions", "/v1/messages", "/v1/completions"]
        .map(str::to_owned)
        .to_vec()
}

fn claim_values(c: &ClaimValuesSpec) -> ClaimConditionIr {
    ClaimConditionIr {
        claim: c.claim.clone(),
        is: ClaimTestIr::AnyOf(c.values.clone()),
    }
}

/// What the references of the inspection fields resolved to.
#[derive(Clone, Debug, Default)]
pub struct Documents {
    /// Documented responses of every OpenAPI source.
    pub responses: Vec<ResponseModelIr>,
    /// `protocols.graphql.schemaRef`.
    pub graphql_schema: Option<String>,
    /// `protocols.grpc.descriptorSetRef`, in base64.
    pub descriptor_set: Option<String>,
    /// `ipReputation.ruleSetRefs`, packed.
    pub addresses: Option<IpSetIr>,
    /// Keys of `rateLimits[].identity.jwt.jwks`, by limit name, and of `callerIdentity` under
    /// [`CALLER_KEYS`].
    pub keys: BTreeMap<String, Vec<Value>>,
    /// Address databases the data plane has.
    pub geo: GeoDatabases,
    /// Secrets the data plane mounts for `webhooks`; `None` when that is not known.
    pub webhook_secrets: Option<Vec<String>>,
    /// How long the scanner of the data plane may take; zero without one.
    pub file_scan: std::time::Duration,
    /// The data plane has counters that all pods share.
    pub distributed: bool,
}

/// The plugin objects of one policy.
#[derive(Clone, Debug, Default)]
pub struct Built {
    /// Objects, in a fixed order.
    pub extensions: Vec<ExtensionIr>,
    /// `PolicyIr.response`: set when an object inspects responses.
    pub response: Option<ResponseIr>,
    /// Warnings.
    pub warnings: Vec<Diagnostic>,
    /// `PolicyIr.timeouts.file_scan_ms`.
    pub file_scan_ms: u64,
}

/// The policy field a plugin object comes from, as it is written in a policy.
pub fn field_of(plugin: &str) -> Option<&'static str> {
    Some(match plugin {
        ids::RESPONSE_VALIDATION => "responseInspection.validation",
        ids::RESPONSE_DLP => "responseInspection.dlp",
        ids::RATE_LIMIT_IDENTITY => "rateLimits[].identity",
        ids::GRAPHQL => "protocols.graphql",
        ids::GRPC => "protocols.grpc",
        ids::WEBSOCKET => "protocols.websocket",
        ids::AI_TRAFFIC => "protocols.ai",
        ids::LLM_BUDGET | ids::LLM_USAGE => "protocols.ai.llm.tokenBudgets",
        ids::IP_REPUTATION | ids::IP_REPUTATION_SET => "ipReputation",
        ids::GEO => "geo",
        ids::TLS_FINGERPRINT => "tlsFingerprint",
        ids::LOGIN_PROTECTION => "loginProtection",
        ids::BOT_PROTECTION => "botProtection",
        ids::WEBHOOKS => "webhooks",
        ids::PAGE_SCRIPTS => "pageScripts",
        ids::API_DISCOVERY => "apiDiscovery",
        ids::FILE_SCAN => "fileScan",
        ids::CALLER => "callerIdentity",
        ids::ACCESS_CONTROL => "accessControl",
        ids::CSRF => "csrf",
        ids::SECURITY_HEADERS => "securityHeaders",
        ids::ADAPTIVE => "ddosProtection",
        _ => return None,
    })
}

/// What the plugins of a policy need from a gateway beyond the request head.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Needs {
    /// Request bodies.
    pub request_body: bool,
    /// Response heads.
    pub response_headers: bool,
    /// Response bodies.
    pub response_body: bool,
}

/// What a plugin needs.
fn needs_of(plugin: &str) -> Needs {
    let mut n = Needs::default();
    match plugin {
        ids::RESPONSE_VALIDATION | ids::RESPONSE_DLP | ids::LLM_USAGE | ids::PAGE_SCRIPTS => {
            n.response_headers = true;
            n.response_body = true;
        }
        ids::ADAPTIVE | ids::SECURITY_HEADERS => n.response_headers = true,
        ids::LOGIN_PROTECTION | ids::API_DISCOVERY | ids::WEBHOOKS => {
            n.request_body = true;
            n.response_headers = true;
        }
        ids::GRAPHQL | ids::GRPC | ids::AI_TRAFFIC | ids::FILE_SCAN | ids::ACCESS_CONTROL => {
            n.request_body = true;
        }
        _ => {}
    }
    n
}

/// What the plugins of `ir` need together.
pub fn needs(ir: &PolicyIr) -> Needs {
    let mut n = Needs::default();
    for e in &ir.extensions {
        let one = needs_of(&e.plugin);
        n.request_body |= one.request_body;
        n.response_headers |= one.response_headers;
        n.response_body |= one.response_body;
    }
    n
}

/// The fields behind `plugins` that `gateway` cannot serve, with the reason. A gateway that asks the
/// data plane only about requests has no response phase, and only FastWAF's own gateway passes
/// the messages of WebSocket connections and the TLS fingerprint of the client.
pub fn unsupported(
    plugins: &[String],
    gateway: fastwaf_core::GatewayKind,
) -> Vec<(&'static str, &'static str)> {
    use fastwaf_core::GatewayKind as G;
    let responses = matches!(
        gateway,
        G::EnvoyGateway | G::Kgateway | G::Istio | G::Fastwaf
    );
    plugins
        .iter()
        .filter_map(|plugin| {
            let field = field_of(plugin)?;
            if plugin == ids::WEBHOOKS && !responses {
                Some((
                    field,
                    "it does not pass responses to FastWAF, so a delivery can pass more than once",
                ))
            } else if needs_of(plugin).response_headers && !responses {
                Some((field, "it does not pass responses to FastWAF"))
            } else if plugin == ids::WEBSOCKET && gateway != G::Fastwaf {
                Some((
                    field,
                    "it does not pass the messages of WebSocket connections to FastWAF",
                ))
            } else if plugin == ids::TLS_FINGERPRINT && gateway != G::Fastwaf {
                Some((
                    field,
                    "it does not tell the TLS fingerprint of its clients, so every client counts as `none`",
                ))
            } else {
                None
            }
        })
        .collect()
}

/// True unless the block says `enabled: false`.
fn on(enabled: Option<bool>) -> bool {
    enabled != Some(false)
}

/// `responseInspection.validation` when it is on.
pub fn active_validation(s: &PolicySettings) -> Option<&ResponseValidationSpec> {
    s.response_inspection
        .as_ref()?
        .validation
        .as_ref()
        .filter(|v| on(v.enabled))
}

/// `protocols.graphql` when it is on.
pub fn active_graphql(s: &PolicySettings) -> Option<&GraphQlSpec> {
    s.protocols
        .as_ref()?
        .graphql
        .as_ref()
        .filter(|v| on(v.enabled))
}

/// `protocols.grpc` when it is on.
pub fn active_grpc(s: &PolicySettings) -> Option<&GrpcSpec> {
    s.protocols
        .as_ref()?
        .grpc
        .as_ref()
        .filter(|v| on(v.enabled))
}

/// `ipReputation` when it is on.
pub fn active_reputation(s: &PolicySettings) -> Option<&IpReputationSpec> {
    s.ip_reputation.as_ref().filter(|v| on(v.enabled))
}

/// The key sets of the rate limits with key `jwtClaim`, by limit name, and of
/// `callerIdentity` under [`CALLER_KEYS`].
pub fn key_sets(s: &PolicySettings) -> impl Iterator<Item = (&str, &JwksSpec)> {
    let caller = s.caller_identity.iter().map(|c| (CALLER_KEYS, &c.jwt.jwks));
    let limits = s.rate_limits.iter().flatten().filter_map(|r| {
        let jwt = r.identity.as_ref()?.jwt.as_ref()?;
        (r.key == "jwtClaim").then_some((r.name.as_str(), &jwt.jwks))
    });
    limits.chain(caller)
}

/// The signature keys of a JSON Web Key Set. Keys for encryption and of types FastWAF does not
/// verify are left out, as identity providers list them next to signature keys; a set with a
/// private or symmetric key is refused.
pub fn read_key_set(text: &[u8]) -> Result<Vec<Value>, String> {
    let set: Value = serde_json::from_slice(text).map_err(|_| "not JSON".to_owned())?;
    let keys = set["keys"]
        .as_array()
        .ok_or("not a JSON Web Key Set: no list \"keys\"")?;
    if keys
        .iter()
        .any(|k| k.get("d").is_some() || k.get("k").is_some())
    {
        return Err("it holds a private or symmetric key; only public keys belong here".to_owned());
    }
    let usable: Vec<Value> = keys
        .iter()
        .filter(|k| {
            k.get("use").is_none_or(|u| u == "sig")
                && matches!(
                    (k["kty"].as_str(), k["crv"].as_str()),
                    (Some("RSA"), _)
                        | (Some("EC"), Some("P-256" | "P-384"))
                        | (Some("OKP"), Some("Ed25519"))
                )
        })
        .cloned()
        .collect();
    if usable.is_empty() {
        return Err("it has no RSA, P-256, P-384 or Ed25519 signature key".to_owned());
    }
    if usable.len() > MAX_KEYS {
        return Err(format!("it has more than {MAX_KEYS} signature keys"));
    }
    Ok(usable)
}

struct Builder {
    cx: Ctx,
    out: Built,
}

impl Builder {
    fn push<T: serde::Serialize>(&mut self, plugin: &str, config: &T) {
        match serde_json::to_value(config) {
            Ok(config) => self.out.extensions.push(ExtensionIr {
                plugin: plugin.to_owned(),
                version: 1,
                config,
            }),
            Err(e) => self
                .cx
                .errors
                .push(bad(field_of(plugin).unwrap_or_default(), e.to_string())),
        }
    }

    fn inactive(&mut self, field: &str, why: &str) {
        self.out.warnings.push(
            Diagnostic::warning(
                codes::POLICY_FEATURE_INACTIVE,
                format!("{field} has no effect: {why}"),
            )
            .with_source("policy")
            .with_pointer(format!("/{}", field.replace('.', "/"))),
        );
    }

    fn bytes(&mut self, v: &Option<crate::crd::Quantity>, at: &str, default: u32) -> u32 {
        let n = self.cx.bytes(v, at, u64::from(default));
        u32::try_from(n)
            .ok()
            .filter(|n| (1..=16 * 1024 * 1024).contains(n))
            .unwrap_or_else(|| {
                self.cx.errors.push(bad(at, "must be between 1 and 16Mi"));
                default
            })
    }

    fn response(&mut self, ri: &ResponseInspectionSpec, docs: &Documents) {
        let before = self.out.extensions.len();
        if let Some(v) = ri.validation.as_ref().filter(|v| on(v.enabled)) {
            if docs.responses.is_empty() {
                self.inactive(
                    "responseInspection.validation",
                    "the policy has no OpenAPI document that can be read",
                );
            } else {
                let action = |a: Option<CheckActionSpec>| check(a);
                self.push(
                    ids::RESPONSE_VALIDATION,
                    &ResponseValidationIr {
                        models: docs.responses.clone(),
                        undocumented_status: action(v.undocumented_status),
                        content_type: action(v.content_type),
                        body: action(v.body),
                    },
                );
            }
        }
        if let Some(d) = ri.dlp.as_ref().filter(|d| on(d.enabled)) {
            self.dlp(d);
        }
        if ri.validation.is_none() && ri.dlp.is_none() {
            self.inactive("responseInspection", "it sets neither validation nor dlp");
        }
        if self.out.extensions.len() == before {
            return;
        }
        let Some(mode) = ri.body_mode else {
            self.cx.errors.push(bad(
                "/responseInspection/bodyMode",
                "bodyMode is required: buffered or streamed",
            ));
            return;
        };
        let mut ir = ResponseIr::new(match mode {
            ResponseBodyModeSpec::Buffered => ResponseBodyMode::Buffered,
            ResponseBodyModeSpec::Streamed => ResponseBodyMode::Streamed,
        });
        ir.max_body_bytes = self.cx.bytes(
            &ri.max_body_bytes,
            "/responseInspection/maxBodyBytes",
            ir.max_body_bytes,
        );
        if ri.oversize_action == Some(OversizeActionSpec::AllowUninspected) {
            ir.oversize_action = OversizeAction::AllowUninspected;
        }
        ir.content_types = ri.content_types.clone().unwrap_or_default();
        ir.max_ratio = self
            .cx
            .int(ri.max_ratio, "/responseInspection/maxRatio", ir.max_ratio);
        self.out.response = Some(ir);
    }

    fn dlp(&mut self, d: &DlpSpec) {
        let rules: Vec<DlpRuleIr> = d
            .rules
            .iter()
            .flatten()
            .enumerate()
            .filter_map(|(i, r)| self.dlp_rule(i, r))
            .collect();
        let leaks = d
            .leaks
            .as_ref()
            .map(|l| LeaksIr {
                stack_traces: l.stack_traces.unwrap_or(true),
                database_errors: l.database_errors.unwrap_or(true),
                any_status: l.any_status.unwrap_or(false),
                action: match l.action {
                    None | Some(LeakActionSpec::Log) => LeakActionIr::Log,
                    Some(LeakActionSpec::Replace) => LeakActionIr::Replace,
                    Some(LeakActionSpec::Block) => LeakActionIr::Block,
                },
            })
            .filter(|l| l.stack_traces || l.database_errors);
        if rules.is_empty() && leaks.is_none() {
            self.inactive("responseInspection.dlp", "it sets neither rules nor leaks");
        } else {
            self.push(ids::RESPONSE_DLP, &DlpIr { rules, leaks });
        }
    }

    fn dlp_rule(&mut self, i: usize, r: &DlpRuleSpec) -> Option<DlpRuleIr> {
        let at = format!("/responseInspection/dlp/rules/{i}");
        let detect = match (r.detect, &r.pattern) {
            (Some(DlpDetectSpec::CardNumber), None) => DlpDetectIr::CardNumber,
            (Some(DlpDetectSpec::Secrets), None) => DlpDetectIr::Secrets,
            (Some(DlpDetectSpec::SignedTokens), None) => DlpDetectIr::SignedTokens,
            (None, Some(p)) => DlpDetectIr::Pattern {
                regex: p.regex.clone(),
                max_length: self
                    .cx
                    .int(p.max_length, &format!("{at}/pattern/maxLength"), 256),
            },
            _ => {
                self.cx
                    .errors
                    .push(bad(&at, "exactly one of detect, pattern is required"));
                return None;
            }
        };
        let action = match r.action {
            None | Some(DlpActionSpec::Log) => DlpActionIr::Log,
            Some(DlpActionSpec::Mask) => DlpActionIr::Mask {
                keep_last: self.cx.int(r.keep_last, &format!("{at}/keepLast"), 0),
            },
            Some(DlpActionSpec::Block) => DlpActionIr::Block,
        };
        Some(DlpRuleIr {
            name: r.name.clone(),
            detect,
            action,
        })
    }

    fn identities(&mut self, s: &PolicySettings, docs: &Documents) {
        let mut limits = BTreeMap::new();
        for (i, r) in s.rate_limits.iter().flatten().enumerate() {
            let Some(id) = &r.identity else { continue };
            let at = format!("/rateLimits/{i}/identity");
            let key = match (r.key.as_str(), &id.jwt, &id.api_key) {
                ("jwtClaim", Some(j), None) => IdentityKeyIr::JwtClaim(JwtClaimIr {
                    header: j.header.clone().unwrap_or_else(|| "authorization".into()),
                    claim: j.claim.clone().unwrap_or_else(|| "sub".into()),
                    issuers: j.issuers.clone().unwrap_or_default(),
                    audiences: j.audiences.clone().unwrap_or_default(),
                    keys: docs.keys.get(&r.name).cloned().unwrap_or_default(),
                }),
                ("apiKey", None, Some(k)) => match (&k.header, &k.query) {
                    (Some(h), None) => IdentityKeyIr::ApiKey(ApiKeyIr::Header(h.clone())),
                    (None, Some(q)) => IdentityKeyIr::ApiKey(ApiKeyIr::Query(q.clone())),
                    _ => {
                        self.cx.errors.push(bad(
                            &format!("{at}/apiKey"),
                            "exactly one of header, query is required",
                        ));
                        continue;
                    }
                },
                // Reported with the rate limit itself.
                _ => continue,
            };
            limits.insert(r.name.clone(), key);
        }
        if !limits.is_empty() {
            self.push(ids::RATE_LIMIT_IDENTITY, &RateLimitIdentityIr { limits });
        }
    }

    fn graphql(&mut self, g: &GraphQlSpec, docs: &Documents) {
        let mut ir = GraphQlIr::new(g.paths.clone().unwrap_or_else(|| vec!["/graphql".into()]));
        let at = |f: &str| format!("/protocols/graphql/{f}");
        ir.schema = docs.graphql_schema.clone();
        ir.max_depth = self.cx.int(g.max_depth, &at("maxDepth"), ir.max_depth);
        ir.max_cost = self.cx.int(g.max_cost, &at("maxCost"), ir.max_cost);
        ir.max_aliases = self
            .cx
            .int(g.max_aliases, &at("maxAliases"), ir.max_aliases);
        ir.max_batch = self.cx.int(g.max_batch, &at("maxBatch"), ir.max_batch);
        ir.max_tokens = self.cx.int(g.max_tokens, &at("maxTokens"), ir.max_tokens);
        ir.default_list_size = self.cx.int(
            g.default_list_size,
            &at("defaultListSize"),
            ir.default_list_size,
        );
        for (field, cost) in g.field_costs.iter().flatten() {
            let cost = self
                .cx
                .int(Some(*cost), &format!("{}/{field}", at("fieldCosts")), 1);
            ir.field_costs.insert(field.clone(), cost);
        }
        ir.introspection = g.introspection.unwrap_or(ir.introspection);
        ir.persisted_queries = g.persisted_queries.unwrap_or(ir.persisted_queries);
        ir.unknown_field = check(g.unknown_field);
        self.push(ids::GRAPHQL, &ir);
    }

    fn grpc(&mut self, g: &GrpcSpec, docs: &Documents) {
        let Some(set) = &docs.descriptor_set else {
            self.inactive("protocols.grpc", "it names no descriptorSetRef");
            return;
        };
        let mut ir = GrpcIr::new(set.clone());
        let at = |f: &str| format!("/protocols/grpc/{f}");
        ir.max_depth = self.cx.int(g.max_depth, &at("maxDepth"), ir.max_depth);
        ir.max_message_bytes = self.bytes(
            &g.max_message_bytes,
            &at("maxMessageBytes"),
            ir.max_message_bytes,
        );
        ir.max_messages = self
            .cx
            .int(g.max_messages, &at("maxMessages"), ir.max_messages);
        ir.max_fields = self.cx.int(g.max_fields, &at("maxFields"), ir.max_fields);
        ir.unknown_method = check(g.unknown_method);
        ir.unknown_field = check(g.unknown_field);
        self.push(ids::GRPC, &ir);
    }

    fn websocket(&mut self, w: &WebSocketSpec) {
        let d = WebSocketIr::default();
        let ir = WebSocketIr {
            max_message_bytes: self.bytes(
                &w.max_message_bytes,
                "/protocols/websocket/maxMessageBytes",
                d.max_message_bytes,
            ),
            max_messages_per_second: self.cx.int(
                w.max_messages_per_second,
                "/protocols/websocket/maxMessagesPerSecond",
                d.max_messages_per_second,
            ),
            binary: w.binary.unwrap_or(d.binary),
            to_client: w.to_client.unwrap_or(d.to_client),
            require_json: w.require_json.unwrap_or(d.require_json),
        };
        self.push(ids::WEBSOCKET, &ir);
    }

    fn ai(&mut self, a: &AiTrafficSpec, docs: &Documents, identified: bool) {
        if a.mcp.is_none() && a.llm.is_none() {
            self.inactive("protocols.ai", "it sets neither mcp nor llm");
            return;
        }
        let mcp = a.mcp.as_ref().map(|m| {
            let at = |f: &str| format!("/protocols/ai/mcp/{f}");
            let mut ir = McpIr::new(m.paths.clone().unwrap_or_else(|| vec!["/mcp".into()]));
            ir.methods = m.methods.clone().unwrap_or_default();
            ir.tools = m.tools.clone().unwrap_or_default();
            ir.max_body_bytes =
                self.bytes(&m.max_body_bytes, &at("maxBodyBytes"), ir.max_body_bytes);
            ir.max_batch = self.cx.int(m.max_batch, &at("maxBatch"), ir.max_batch);
            ir.max_argument_bytes = self.bytes(
                &m.max_argument_bytes,
                &at("maxArgumentBytes"),
                ir.max_argument_bytes,
            );
            ir.min_version = m.min_protocol_version.clone().unwrap_or_default();
            ir.tool_rules = m
                .tool_rules
                .iter()
                .flatten()
                .map(|r| ToolRuleIr {
                    name: r.name.clone(),
                    tools: r.tools.clone(),
                    require: r.require.iter().map(claim_values).collect(),
                })
                .collect();
            if !ir.tool_rules.is_empty() && !identified {
                self.cx
                    .errors
                    .push(bad(&at("toolRules"), "requires callerIdentity"));
            }
            ir
        });
        let llm = a.llm.as_ref().map(|l| {
            let at = |f: &str| format!("/protocols/ai/llm/{f}");
            let mut ir = LlmIr::new(l.paths.clone().unwrap_or_else(llm_paths));
            ir.models = l.models.clone().unwrap_or_default();
            ir.max_body_bytes =
                self.bytes(&l.max_body_bytes, &at("maxBodyBytes"), ir.max_body_bytes);
            ir.max_messages = self
                .cx
                .int(l.max_messages, &at("maxMessages"), ir.max_messages);
            ir.max_prompt_chars = self.cx.int(
                l.max_prompt_chars,
                &at("maxPromptChars"),
                ir.max_prompt_chars,
            );
            ir.max_output_tokens = self.cx.int(
                l.max_output_tokens,
                &at("maxOutputTokens"),
                ir.max_output_tokens,
            );
            ir
        });
        let score = a.prompt_injection.as_ref();
        let prompt_injection = match score.and_then(|p| p.action) {
            Some(PromptInjectionActionSpec::Ignore) => PromptInjectionIr::Off,
            None | Some(PromptInjectionActionSpec::Count) => PromptInjectionIr::Count,
            Some(PromptInjectionActionSpec::Score) => {
                let at = "/protocols/ai/promptInjection/score";
                match score.and_then(|p| p.score) {
                    Some(n) => PromptInjectionIr::Score(self.cx.int(Some(n), at, 1)),
                    None => {
                        self.cx.errors.push(bad(at, "action score requires score"));
                        return;
                    }
                }
            }
        };
        self.push(
            ids::AI_TRAFFIC,
            &AiTrafficIr {
                mcp,
                llm,
                prompt_injection,
            },
        );
        if let Some(l) = a.llm.as_ref().filter(|l| l.token_budgets.is_some()) {
            self.budgets(l, docs, identified);
        }
    }

    fn budgets(&mut self, l: &LlmSpec, docs: &Documents, identified: bool) {
        let mut ir = LlmBudgetIr {
            paths: l.paths.clone().unwrap_or_else(llm_paths),
            budgets: Vec::new(),
        };
        for (i, b) in l.token_budgets.iter().flatten().enumerate() {
            let at = format!("/protocols/ai/llm/tokenBudgets/{i}");
            let key = match (b.key, &b.claim, &b.header) {
                (BudgetKeySpec::Claim, Some(c), None) if identified => {
                    BudgetKeyIr::Claim(c.clone())
                }
                (BudgetKeySpec::Claim, Some(_), None) => {
                    self.cx
                        .errors
                        .push(bad(&at, "key claim requires callerIdentity"));
                    continue;
                }
                (BudgetKeySpec::Header, None, Some(h)) => BudgetKeyIr::Header(h.clone()),
                (BudgetKeySpec::ClientIp, None, None) => BudgetKeyIr::ClientIp,
                _ => {
                    self.cx.errors.push(bad(
                        &at,
                        "key claim requires only claim, key header only header, clientIP neither",
                    ));
                    continue;
                }
            };
            let shared = b.distributed == Some(true);
            if shared && !docs.distributed {
                self.inactive(
                    &format!("protocols.ai.llm.tokenBudgets[{}].distributed", b.name),
                    "the data plane has no shared store, so each pod counts on its own",
                );
            }
            ir.budgets.push(BudgetIr {
                name: b.name.clone(),
                key,
                tokens: self.cx.int(Some(b.tokens), &format!("{at}/tokens"), 1),
                period_ms: self
                    .cx
                    .duration(&b.period, &format!("{at}/period"), 24 * 3_600_000),
                block: b.action != Some(BlockOrLog::Log),
                shared: shared && docs.distributed,
            });
        }
        if ir.budgets.is_empty() {
            return;
        }
        self.push(ids::LLM_BUDGET, &ir);
        self.push(ids::LLM_USAGE, &ir);
        // Reading the usage changes nothing in an answer, so nothing has to wait for it.
        self.out
            .response
            .get_or_insert_with(|| ResponseIr::new(ResponseBodyMode::Streamed));
    }

    /// The action of an `ipReputation` category or `geo` rule at `at`.
    fn reaction(
        &mut self,
        at: &str,
        action: ReputationActionKind,
        tag: &Option<String>,
        score: Option<i64>,
    ) -> Option<ReputationActionIr> {
        Some(match (action, tag, score) {
            (ReputationActionKind::Log, None, None) => ReputationActionIr::Log,
            (ReputationActionKind::Block, None, None) => ReputationActionIr::Block,
            (ReputationActionKind::Tag, Some(t), None) => ReputationActionIr::Tag(t.clone()),
            (ReputationActionKind::Score, None, Some(n)) => {
                ReputationActionIr::Score(self.cx.int(Some(n), &format!("{at}/score"), 1))
            }
            _ => {
                self.cx.errors.push(bad(
                    at,
                    "action tag requires only tag, action score only score, the others neither",
                ));
                return None;
            }
        })
    }

    fn geo(&mut self, g: &GeoSpec, docs: &Documents) {
        let mut ir = GeoIr::default();
        let mut needs = [false; 2];
        for (i, r) in g.rules.iter().flatten().enumerate() {
            let at = format!("/geo/rules/{i}");
            let Some(action) = self.reaction(&at, r.action, &r.tag, r.score) else {
                continue;
            };
            let mut asns = |list: &Option<Vec<i64>>, field: &str| -> Vec<u32> {
                list.iter()
                    .flatten()
                    .map(|n| self.cx.int(Some(*n), &format!("{at}/{field}"), 0))
                    .collect()
            };
            let rule = GeoRuleIr {
                name: r.name.clone(),
                countries: r.countries.clone().unwrap_or_default(),
                not_countries: r.not_countries.clone().unwrap_or_default(),
                asns: asns(&r.asns, "asns"),
                not_asns: asns(&r.not_asns, "notAsns"),
                action,
            };
            let countries = !rule.countries.is_empty() || !rule.not_countries.is_empty();
            let networks = !rule.asns.is_empty() || !rule.not_asns.is_empty();
            if !countries && !networks {
                self.cx.errors.push(bad(
                    &at,
                    "a rule needs countries, notCountries, asns or notAsns",
                ));
                continue;
            }
            needs = [needs[0] | countries, needs[1] | networks];
            ir.rules.push(rule);
        }
        if ir.rules.is_empty() {
            self.inactive("geo", "it has no rules");
            return;
        }
        for (needed, there, what, value) in [
            (needs[0], docs.geo.country, "country", "geo.countryDatabase"),
            (needs[1], docs.geo.network, "network", "geo.networkDatabase"),
        ] {
            if needed && !there {
                self.out.warnings.push(
                    Diagnostic::warning(
                        codes::POLICY_FEATURE_INACTIVE,
                        format!(
                            "geo: the data plane has no {what} database, so the {what} of every client is unknown; set {value} in the Helm values"
                        ),
                    )
                    .with_source("policy")
                    .with_pointer("/geo/rules"),
                );
            }
        }
        self.push(ids::GEO, &ir);
    }

    fn tls_fingerprint(&mut self, t: &TlsFingerprintSpec) {
        let mut ir = TlsFingerprintIr::default();
        for (i, r) in t.rules.iter().flatten().enumerate() {
            let at = format!("/tlsFingerprint/rules/{i}");
            let Some(action) = self.reaction(&at, r.action, &r.tag, r.score) else {
                continue;
            };
            let rule = TlsFingerprintRuleIr {
                name: r.name.clone(),
                ja4: r.ja4.clone().unwrap_or_default(),
                not_ja4: r.not_ja4.clone().unwrap_or_default(),
                action,
            };
            if rule.ja4.is_empty() == rule.not_ja4.is_empty() {
                self.cx
                    .errors
                    .push(bad(&at, "a rule needs either ja4 or notJa4"));
                continue;
            }
            ir.rules.push(rule);
        }
        if ir.rules.is_empty() {
            self.inactive("tlsFingerprint", "it has no rules");
            return;
        }
        self.push(ids::TLS_FINGERPRINT, &ir);
    }

    fn caller(&mut self, c: &CallerIdentitySpec, docs: &Documents) {
        let ir = TokenIr {
            header: c
                .jwt
                .header
                .clone()
                .unwrap_or_else(|| "authorization".into()),
            issuers: c.jwt.issuers.clone().unwrap_or_default(),
            audiences: c.jwt.audiences.clone().unwrap_or_default(),
            keys: docs.keys.get(CALLER_KEYS).cloned().unwrap_or_default(),
        };
        self.push(ids::CALLER, &ir);
    }

    fn claim(&mut self, at: &str, c: &ClaimConditionSpec) -> Option<ClaimConditionIr> {
        let optional = c.optional.unwrap_or(false);
        let is = match (&c.values, &c.path, &c.field, &c.header) {
            (Some(v), None, None, None) => ClaimTestIr::AnyOf(v.clone()),
            (None, Some(p), None, None) => ClaimTestIr::Path(p.clone()),
            (None, None, Some(f), None) => ClaimTestIr::Field {
                name: f.clone(),
                optional,
            },
            (None, None, None, Some(h)) => ClaimTestIr::Header {
                name: h.clone(),
                optional,
            },
            _ => {
                self.cx.errors.push(bad(
                    at,
                    "exactly one of values, path, field, header is required",
                ));
                return None;
            }
        };
        Some(ClaimConditionIr {
            claim: c.claim.clone(),
            is,
        })
    }

    fn access(&mut self, a: &AccessControlSpec, identified: bool) {
        let mut ir = AccessControlIr::default();
        for (i, r) in a.rules.iter().flatten().enumerate() {
            let at = format!("/accessControl/rules/{i}");
            let require = r
                .require
                .iter()
                .enumerate()
                .filter_map(|(k, c)| self.claim(&format!("{at}/require/{k}"), c))
                .collect();
            ir.rules.push(AccessRuleIr {
                name: r.name.clone(),
                path: r.path.clone(),
                methods: r.methods.clone().unwrap_or_default(),
                require,
                unless: r.unless.iter().flatten().map(claim_values).collect(),
                block: r.action.unwrap_or_default() == BlockOrLog::Block,
            });
        }
        if !ir.rules.is_empty() && !identified {
            self.cx
                .errors
                .push(bad("/accessControl/rules", "rules need callerIdentity"));
            return;
        }
        if let Some(e) = &a.enumeration {
            let at = "/accessControl/enumeration";
            let Some(action) = self.reaction(at, e.action, &e.tag, e.score) else {
                return;
            };
            ir.enumeration = Some(EnumerationIr {
                paths: e.paths.clone(),
                objects: self.cx.int(Some(e.objects), &format!("{at}/objects"), 1),
                period_ms: self
                    .cx
                    .duration(&e.period, &format!("{at}/period"), 600_000),
                action,
            });
        }
        if ir.rules.is_empty() && ir.enumeration.is_none() {
            self.inactive("accessControl", "it has no rules and no enumeration");
            return;
        }
        self.push(ids::ACCESS_CONTROL, &ir);
    }

    fn csrf(&mut self, c: &CsrfSpec) {
        let ir = CsrfIr {
            trusted_origins: c.trusted_origins.clone().unwrap_or_default(),
            exempt_paths: c.exempt_paths.clone().unwrap_or_default(),
            block: c.action.unwrap_or_default() == BlockOrLog::Block,
        };
        self.push(ids::CSRF, &ir);
    }

    fn security_headers(&mut self, h: &SecurityHeadersSpec) {
        let hsts = h.strict_transport_security.as_ref().map(|s| {
            let mut v = format!("max-age={}", s.max_age_seconds.max(0));
            if s.include_sub_domains == Some(true) {
                v.push_str("; includeSubDomains");
            }
            if s.preload == Some(true) {
                v.push_str("; preload");
            }
            v
        });
        let frames = h.frame_options.map(|f| match f {
            FrameOptions::Deny => "DENY".to_owned(),
            FrameOptions::SameOrigin => "SAMEORIGIN".to_owned(),
        });
        let sniff = (h.no_sniff == Some(true)).then(|| "nosniff".to_owned());
        let set: BTreeMap<String, String> = [
            ("strict-transport-security", hsts),
            ("content-security-policy", h.content_security_policy.clone()),
            (
                "content-security-policy-report-only",
                h.content_security_policy_report_only.clone(),
            ),
            ("x-content-type-options", sniff),
            ("x-frame-options", frames),
            ("referrer-policy", h.referrer_policy.clone()),
            ("permissions-policy", h.permissions_policy.clone()),
        ]
        .into_iter()
        .filter_map(|(k, v)| Some((k.to_owned(), v?)))
        .collect();
        let remove: Vec<String> = h
            .remove
            .iter()
            .flatten()
            .map(|n| n.to_ascii_lowercase())
            .collect();
        const FRAMING: [&str; 6] = [
            "connection",
            "content-encoding",
            "content-length",
            "content-type",
            "transfer-encoding",
            "upgrade",
        ];
        if let Some(n) = remove
            .iter()
            .find(|n| set.contains_key(*n) || FRAMING.contains(&n.as_str()))
        {
            self.cx.errors.push(bad(
                "/securityHeaders/remove",
                format!("{n} cannot be removed"),
            ));
        }
        if set.is_empty() && remove.is_empty() {
            self.inactive("securityHeaders", "it sets and removes nothing");
            return;
        }
        let replace = h.replace.unwrap_or(false);
        self.push(
            ids::SECURITY_HEADERS,
            &SecurityHeadersIr {
                set,
                remove,
                replace,
            },
        );
    }

    fn files(&mut self, f: &FileScanSpec, docs: &Documents) {
        if docs.file_scan.is_zero() {
            self.inactive(
                "fileScan",
                "the data plane has no scanner, so uploads get the failure mode; set fileScan.address in the Helm values",
            );
        }
        // A second for the way to the gateway and back.
        self.out.file_scan_ms =
            u64::try_from(docs.file_scan.as_millis()).unwrap_or(u64::MAX) + 1000;
        let block = f.action.unwrap_or_default() == BlockOrLog::Block;
        self.push(ids::FILE_SCAN, &FileScanIr { block });
    }

    fn bots(&mut self, b: &BotProtectionSpec, docs: &Documents) {
        let c = b.challenge.clone().unwrap_or_default();
        let validity = "/botProtection/challenge/validity";
        let valid_ms = self.cx.duration(&c.validity, validity, 3_600_000);
        if !(60_000..=604_800_000).contains(&valid_ms) {
            self.cx
                .errors
                .push(bad(validity, "must be between 1m and 168h"));
        }
        let mut ir = BotProtectionIr {
            rules: Vec::new(),
            difficulty: self
                .cx
                .int(c.difficulty, "/botProtection/challenge/difficulty", 17),
            valid_seconds: valid_ms / 1000,
        };
        let mut networks = false;
        for (i, r) in b.rules.iter().flatten().enumerate() {
            let at = format!("/botProtection/rules/{i}");
            let action = match (r.action, &r.tag, r.score) {
                (BotActionKind::Allow, None, None) => BotActionIr::Allow,
                (BotActionKind::Log, None, None) => BotActionIr::Log,
                (BotActionKind::Challenge, None, None) => BotActionIr::Challenge,
                (BotActionKind::Block, None, None) => BotActionIr::Block,
                (BotActionKind::Tag, Some(t), None) => BotActionIr::Tag(t.clone()),
                (BotActionKind::Score, None, Some(n)) => {
                    BotActionIr::Score(self.cx.int(Some(n), &format!("{at}/score"), 1))
                }
                _ => {
                    self.cx.errors.push(bad(
                        &at,
                        "action tag requires only tag, action score only score, the others neither",
                    ));
                    continue;
                }
            };
            networks |= r.asns.is_some();
            ir.rules.push(BotRuleIr {
                name: r.name.clone(),
                paths: r.paths.clone().unwrap_or_default(),
                methods: r.methods.clone().unwrap_or_default(),
                user_agents: r.user_agents.clone().unwrap_or_default(),
                asns: r
                    .asns
                    .iter()
                    .flatten()
                    .map(|n| self.cx.int(Some(*n), &format!("{at}/asns"), 0))
                    .collect(),
                signs: r
                    .signs
                    .iter()
                    .flatten()
                    .map(|s| match s {
                        BotSignSpec::NoUserAgent => BotSign::NoUserAgent,
                        BotSignSpec::Tool => BotSign::Tool,
                        BotSignSpec::Crawler => BotSign::Crawler,
                        BotSignSpec::FakeBrowser => BotSign::FakeBrowser,
                    })
                    .collect(),
                action,
            });
        }
        if ir.rules.is_empty() {
            self.inactive("botProtection", "it has no rules");
            return;
        }
        if networks && !docs.geo.network {
            self.out.warnings.push(
                Diagnostic::warning(
                    codes::POLICY_FEATURE_INACTIVE,
                    "botProtection: the data plane has no network database, so rules with asns match nobody; set geo.networkDatabase in the Helm values",
                )
                .with_source("policy")
                .with_pointer("/botProtection/rules"),
            );
        }
        self.push(ids::BOT_PROTECTION, &ir);
    }

    fn login_limit(&mut self, field: &str, l: &Option<LoginLimitSpec>) -> Option<LoginLimitIr> {
        let l = l.as_ref()?;
        let at = format!("/loginProtection/{field}");
        let action = self.reaction(&at, l.action, &l.tag, l.score)?;
        let period_ms = self
            .cx
            .duration(&l.period, &format!("{at}/period"), 600_000);
        if !(1000..=86_400_000).contains(&period_ms) {
            self.cx
                .errors
                .push(bad(&format!("{at}/period"), "must be between 1s and 24h"));
        }
        Some(LoginLimitIr {
            failures: self
                .cx
                .int(Some(l.failures), &format!("{at}/failures"), 1)
                .max(1),
            period_ms,
            action,
        })
    }

    fn login(&mut self, l: &LoginProtectionSpec) {
        let mut ir = LoginProtectionIr {
            endpoints: Vec::new(),
            per_client: self.login_limit("perClient", &l.per_client),
            per_account: self.login_limit("perAccount", &l.per_account),
            per_endpoint: self.login_limit("perEndpoint", &l.per_endpoint),
        };
        for (i, e) in l.endpoints.iter().flatten().enumerate() {
            let at = format!("/loginProtection/endpoints/{i}");
            let statuses = e.failure_statuses.clone().unwrap_or_else(|| vec![401, 403]);
            if ir.per_account.is_some() && e.account_field.is_none() {
                self.out.warnings.push(
                    Diagnostic::warning(
                        codes::POLICY_FEATURE_INACTIVE,
                        format!(
                            "loginProtection: perAccount does not count at endpoint {}, which has no accountField",
                            e.name
                        ),
                    )
                    .with_source("policy")
                    .with_pointer(&at),
                );
            }
            ir.endpoints.push(LoginEndpointIr {
                name: e.name.clone(),
                path: e.path.clone(),
                methods: e.methods.clone().unwrap_or_else(|| vec!["POST".into()]),
                account_field: e.account_field.clone(),
                failure_statuses: statuses
                    .iter()
                    .map(|s| self.cx.int(Some(*s), &format!("{at}/failureStatuses"), 401))
                    .collect(),
                failure_locations: e.failure_locations.clone().unwrap_or_default(),
            });
        }
        if ir.endpoints.is_empty() {
            self.inactive("loginProtection", "it has no endpoints");
        } else if ir.per_client.is_none() && ir.per_account.is_none() && ir.per_endpoint.is_none() {
            self.inactive("loginProtection", "it has no limit");
        } else {
            self.push(ids::LOGIN_PROTECTION, &ir);
        }
    }

    fn webhooks(&mut self, w: &WebhooksSpec, docs: &Documents) {
        let mut ir = WebhooksIr::default();
        for (i, e) in w.endpoints.iter().flatten().enumerate() {
            let at = format!("/webhooks/endpoints/{i}");
            let Some(signature) = signature(e) else {
                let why = "sender custom needs custom, and its timestampHeader and {timestamp} in signed need each other";
                self.cx.errors.push(bad(&at, why));
                continue;
            };
            let tolerance_ms = self
                .cx
                .duration(&e.tolerance, &format!("{at}/tolerance"), 300_000);
            if !(1000..=86_400_000).contains(&tolerance_ms) {
                self.cx.errors.push(bad(
                    &format!("{at}/tolerance"),
                    "must be between 1s and 24h",
                ));
            }
            let mounted = docs.webhook_secrets.as_ref();
            if mounted.is_some_and(|all| !all.contains(&e.secret.name)) {
                self.out.warnings.push(
                    Diagnostic::warning(
                        codes::POLICY_FEATURE_INACTIVE,
                        format!(
                            "webhooks: the data plane does not mount Secret {}, so endpoint {} accepts nothing; add it to webhooks.secrets in the Helm values",
                            e.secret.name, e.name
                        ),
                    )
                    .with_source("policy")
                    .with_pointer(&at),
                );
            }
            ir.endpoints.push(WebhookIr {
                name: e.name.clone(),
                paths: e.paths.clone(),
                signature,
                secret: e.secret.name.clone(),
                keys: e.secret.keys.clone(),
                tolerance_ms,
                block: e.action.unwrap_or_default() == BlockOrLog::Block,
            });
        }
        if ir.endpoints.is_empty() {
            self.inactive("webhooks", "it has no endpoints");
        } else {
            self.push(ids::WEBHOOKS, &ir);
        }
    }

    fn page_scripts(&mut self, p: &PageScriptsSpec) {
        let mut ir = PageScriptsIr {
            pages: p.pages.clone().unwrap_or_default(),
            scripts: Vec::new(),
            require_integrity: p.require_integrity.unwrap_or(false),
            block: p.action == Some(BlockOrLog::Block),
        };
        if ir.pages.is_empty() {
            self.inactive("pageScripts", "it has no pages");
            return;
        }
        for (i, s) in p.scripts.iter().flatten().enumerate() {
            if s.url.is_some() == s.sha256.is_some() {
                self.cx.errors.push(bad(
                    &format!("/pageScripts/scripts/{i}"),
                    "exactly one of url, sha256 is required",
                ));
                continue;
            }
            ir.scripts.push(PageScriptIr {
                name: s.name.clone(),
                url: s.url.clone(),
                sha256: s.sha256.clone().unwrap_or_default(),
            });
        }
        self.push(ids::PAGE_SCRIPTS, &ir);
        // A page is never changed, so nothing has to wait for the end of it.
        self.out.response.get_or_insert_with(|| {
            let mut r = ResponseIr::new(ResponseBodyMode::Streamed);
            r.max_body_bytes = 8 << 20;
            if !ir.block {
                r.oversize_action = OversizeAction::AllowUninspected;
            }
            r
        });
    }

    fn reputation(&mut self, r: &IpReputationSpec, docs: &Documents) {
        let Some(set) = &docs.addresses else {
            self.inactive("ipReputation", "it names no ruleSetRefs");
            return;
        };
        let mut ir = IpReputationIr::default();
        for (name, c) in r.categories.iter().flatten() {
            let at = format!("/ipReputation/categories/{name}");
            let Some(action) = self.reaction(&at, c.action, &c.tag, c.score) else {
                continue;
            };
            if !set.categories.contains_key(name) {
                self.out.warnings.push(
                    Diagnostic::warning(
                        codes::POLICY_FEATURE_INACTIVE,
                        format!(
                            "ipReputation: no rule set has a category {name}; there are: {}",
                            set.categories
                                .keys()
                                .take(16)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    )
                    .with_source("policy")
                    .with_pointer(at),
                );
            }
            ir.categories.insert(name.clone(), action);
        }
        if ir.categories.is_empty() {
            self.inactive("ipReputation", "it has no action in categories");
            return;
        }
        self.push(ids::IP_REPUTATION, &ir);
        self.push(ids::IP_REPUTATION_SET, set);
    }
}

/// How the sender of an endpoint signs; `None` when `custom` does not say it.
fn signature(e: &WebhookSpec) -> Option<WebhookSignatureIr> {
    let header = |header: &str, prefix: &str, encoding| WebhookSignatureIr::Header {
        header: header.into(),
        prefix: prefix.into(),
        encoding,
        hash: SignatureHashIr::Sha256,
        timestamp_header: None,
        before: String::new(),
    };
    Some(match (e.sender, &e.custom) {
        (WebhookSenderSpec::Stripe, None) => WebhookSignatureIr::Stripe,
        (WebhookSenderSpec::Standard, None) => WebhookSignatureIr::Standard,
        (WebhookSenderSpec::Github, None) => {
            header("x-hub-signature-256", "sha256=", SignatureEncodingIr::Hex)
        }
        (WebhookSenderSpec::Shopify, None) => {
            header("x-shopify-hmac-sha256", "", SignatureEncodingIr::Base64)
        }
        (WebhookSenderSpec::Slack, None) => WebhookSignatureIr::Header {
            header: "x-slack-signature".into(),
            prefix: "v0=".into(),
            encoding: SignatureEncodingIr::Hex,
            hash: SignatureHashIr::Sha256,
            timestamp_header: Some("x-slack-request-timestamp".into()),
            before: "v0:{timestamp}:".into(),
        },
        (WebhookSenderSpec::Custom, Some(c)) => {
            let before = match &c.signed {
                Some(s) => s.strip_suffix("{body}")?.to_owned(),
                None => String::new(),
            };
            if c.timestamp_header.is_some() != before.contains("{timestamp}") {
                return None;
            }
            WebhookSignatureIr::Header {
                header: c.header.to_ascii_lowercase(),
                prefix: c.prefix.clone().unwrap_or_default(),
                encoding: match c.encoding.unwrap_or_default() {
                    SignatureEncodingSpec::Hex => SignatureEncodingIr::Hex,
                    SignatureEncodingSpec::Base64 => SignatureEncodingIr::Base64,
                },
                hash: match c.hash.unwrap_or_default() {
                    SignatureHashSpec::SHA256 => SignatureHashIr::Sha256,
                    SignatureHashSpec::SHA512 => SignatureHashIr::Sha512,
                },
                timestamp_header: c.timestamp_header.as_ref().map(|h| h.to_ascii_lowercase()),
                before,
            }
        }
        _ => return None,
    })
}

fn check(a: Option<CheckActionSpec>) -> CheckAction {
    match a {
        None | Some(CheckActionSpec::Log) => CheckAction::Log,
        Some(CheckActionSpec::Block) => CheckAction::Block,
    }
}

/// Builds the plugin objects of merged settings.
pub fn build(s: &PolicySettings, docs: &Documents) -> Result<Built, Vec<Diagnostic>> {
    let mut b = Builder {
        cx: Ctx::default(),
        out: Built::default(),
    };
    if let Some(ri) = &s.response_inspection {
        b.response(ri, docs);
    }
    b.identities(s, docs);
    if let Some(g) = active_graphql(s) {
        b.graphql(g, docs);
    }
    if let Some(g) = active_grpc(s) {
        b.grpc(g, docs);
    }
    if let Some(p) = &s.protocols {
        if let Some(w) = p.websocket.as_ref().filter(|w| on(w.enabled)) {
            b.websocket(w);
        }
        if let Some(a) = p.ai.as_ref().filter(|a| on(a.enabled)) {
            b.ai(a, docs, s.caller_identity.is_some());
        }
    }
    if let Some(r) = active_reputation(s) {
        b.reputation(r, docs);
    }
    if let Some(g) = s.geo.as_ref().filter(|g| on(g.enabled)) {
        b.geo(g, docs);
    }
    if let Some(t) = s.tls_fingerprint.as_ref().filter(|t| on(t.enabled)) {
        b.tls_fingerprint(t);
    }
    if let Some(l) = s.login_protection.as_ref().filter(|l| on(l.enabled)) {
        b.login(l);
    }
    if let Some(w) = s.webhooks.as_ref().filter(|w| on(w.enabled)) {
        b.webhooks(w, docs);
    }
    if let Some(p) = s.page_scripts.as_ref().filter(|p| on(p.enabled)) {
        b.page_scripts(p);
    }
    if s.api_discovery.as_ref().is_some_and(|p| on(p.enabled)) {
        b.push(ids::API_DISCOVERY, &ApiDiscoveryIr {});
    }
    if let Some(f) = s.file_scan.as_ref().filter(|f| on(f.enabled)) {
        b.files(f, docs);
    }
    if let Some(c) = &s.caller_identity {
        b.caller(c, docs);
    }
    if let Some(a) = s.access_control.as_ref().filter(|a| on(a.enabled)) {
        b.access(a, s.caller_identity.is_some());
    }
    if let Some(c) = s.csrf.as_ref().filter(|c| on(c.enabled)) {
        b.csrf(c);
    }
    if let Some(h) = s.security_headers.as_ref().filter(|h| on(h.enabled)) {
        b.security_headers(h);
    }
    if let Some(p) = s.bot_protection.as_ref().filter(|p| on(p.enabled)) {
        b.bots(p, docs);
    }
    if let Some(d) = s.ddos_protection.as_ref().filter(|d| on(d.enabled)) {
        let v = AdaptiveIr::default();
        let at = |f: &str| format!("/ddosProtection/{f}");
        let cx = &mut b.cx;
        let ir = AdaptiveIr {
            enforce: d.mode == Some(DdosModeSpec::Enforce),
            min_requests_per_second: cx.int(
                d.min_requests_per_second,
                &at("minRequestsPerSecond"),
                v.min_requests_per_second,
            ),
            rate_percent: cx.int(d.rate_percent, &at("ratePercent"), v.rate_percent),
            latency_percent: cx.int(d.latency_percent, &at("latencyPercent"), v.latency_percent),
            learning_seconds: cx.int(
                d.learning_seconds,
                &at("learningSeconds"),
                v.learning_seconds,
            ),
            retry_after_seconds: cx.int(
                d.retry_after_seconds,
                &at("retryAfterSeconds"),
                v.retry_after_seconds,
            ),
        };
        b.push(ids::ADAPTIVE, &ir);
    }
    if b.cx.errors.is_empty() {
        Ok(b.out)
    } else {
        Err(b.cx.errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_core::GatewayKind;
    use serde_json::json;

    fn settings(v: Value) -> PolicySettings {
        serde_json::from_value(v).unwrap()
    }

    fn plugins(b: &Built) -> Vec<&str> {
        b.extensions.iter().map(|e| e.plugin.as_str()).collect()
    }

    #[test]
    fn every_block_becomes_its_object() {
        let s = settings(json!({
            "responseInspection": {
                "bodyMode": "streamed", "maxBodyBytes": "2Mi", "maxRatio": 20,
                "validation": {"body": "block"},
                "dlp": {"rules": [
                    {"name": "cards", "detect": "cardNumber", "action": "mask", "keepLast": 4},
                    {"name": "ids", "pattern": {"regex": "EMP-[0-9]{6}"}, "action": "block"}
                ], "leaks": {"action": "replace"}}
            },
            "rateLimits": [
                {"name": "per-user", "key": "jwtClaim", "requests": 5,
                 "identity": {"jwt": {"jwks": {"inline": "{}"}, "issuers": ["https://id.example.com"]}}},
                {"name": "per-key", "key": "apiKey", "requests": 5, "identity": {"apiKey": {"header": "X-Api-Key"}}}
            ],
            "protocols": {
                "graphql": {"maxDepth": 7, "fieldCosts": {"Query.search": 50}},
                "grpc": {"maxMessageBytes": "1Mi", "unknownMethod": "block"},
                "websocket": {"requireJson": true},
                "ai": {"mcp": {"tools": ["search*"], "minProtocolVersion": "2026-07-28", "toolRules": [
                        {"name": "refunds", "tools": ["refund*"], "require": [{"claim": "scope", "values": ["refund"]}]}
                    ]}, "llm": {"tokenBudgets": [
                        {"name": "user", "key": "claim", "claim": "sub", "tokens": 1000, "period": "1h", "distributed": true},
                        {"name": "key", "key": "header", "header": "X-Api-Key", "tokens": 5, "action": "log"}
                    ]}, "promptInjection": {"action": "score", "score": 4}}
            },
            "ipReputation": {"categories": {"tor": {"action": "tag", "tag": "tor"}, "gone": {"action": "block"}}},
            "geo": {"rules": [
                {"name": "here", "notCountries": ["UA", "ZZ"], "action": "block"},
                {"name": "hosting", "asns": [64496, 4294967295_i64], "action": "score", "score": 3}
            ]},
            "tlsFingerprint": {"rules": [{"name": "tools", "ja4": ["t13d1516h2_*", "none"], "action": "tag", "tag": "tool"}]},
            "apiDiscovery": {},
            "webhooks": {"endpoints": [
                {"name": "code", "paths": ["/github"], "sender": "github", "secret": {"name": "hooks", "keys": ["a", "b"]}},
                {"name": "own", "paths": ["/own/*"], "sender": "custom", "action": "log", "tolerance": "1h",
                 "custom": {"header": "X-Sign", "hash": "SHA512", "encoding": "base64", "timestampHeader": "X-Time",
                            "signed": "{timestamp}.{body}"},
                 "secret": {"name": "gone", "keys": ["a"]}}
            ]},
            "pageScripts": {"pages": ["/checkout/*"], "requireIntegrity": true, "scripts": [
                {"name": "card", "url": "https://js.example.com/v3/*", "reason": "card form"},
                {"name": "start", "sha256": ["47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="]}
            ]},
            "fileScan": {"action": "log"},
            "callerIdentity": {"jwt": {"audiences": ["shop"], "jwks": {"inline": "{}"}}},
            "accessControl": {
                "rules": [{"name": "own", "path": "/users/{id}/*", "require": [
                    {"claim": "sub", "path": "id"}, {"claim": "tenant", "field": "/tenant", "optional": true}
                ], "unless": [{"claim": "scope", "values": ["admin"]}]}],
                "enumeration": {"paths": ["/users/{id}"], "objects": 50, "action": "block"}
            },
            "csrf": {"trustedOrigins": ["https://*.example.com"]},
            "securityHeaders": {"strictTransportSecurity": {"maxAgeSeconds": 300, "includeSubDomains": true},
                "noSniff": true, "frameOptions": "sameOrigin", "remove": ["Server"]},
            "botProtection": {"rules": [
                {"name": "search", "userAgents": ["Examplebot"], "asns": [64496], "action": "allow"},
                {"name": "tools", "signs": ["tool", "fakeBrowser"], "action": "challenge"}
            ], "challenge": {"validity": "30m"}},
            "loginProtection": {
                "endpoints": [{"name": "web", "path": "/login"}],
                "perClient": {"failures": 10, "action": "block"},
                "perAccount": {"failures": 20, "period": "1h", "action": "score", "score": 5}
            },
            "ddosProtection": {"mode": "enforce", "ratePercent": 400}
        }));
        let docs = Documents {
            responses: vec![ResponseModelIr::default()],
            distributed: false,
            graphql_schema: Some("type Query { search: Int }".into()),
            descriptor_set: Some("Cg==".into()),
            addresses: Some(IpSetIr {
                categories: BTreeMap::from([("tor".into(), Default::default())]),
            }),
            keys: BTreeMap::from([("per-user".into(), vec![json!({"kty": "RSA"})])]),
            file_scan: std::time::Duration::from_secs(10),
            webhook_secrets: Some(vec!["hooks".into()]),
            geo: GeoDatabases {
                country: true,
                network: false,
            },
        };
        let b = build(&s, &docs).unwrap();
        assert_eq!(
            plugins(&b),
            [
                ids::RESPONSE_VALIDATION,
                ids::RESPONSE_DLP,
                ids::RATE_LIMIT_IDENTITY,
                ids::GRAPHQL,
                ids::GRPC,
                ids::WEBSOCKET,
                ids::AI_TRAFFIC,
                ids::LLM_BUDGET,
                ids::LLM_USAGE,
                ids::IP_REPUTATION,
                ids::IP_REPUTATION_SET,
                ids::GEO,
                ids::TLS_FINGERPRINT,
                ids::LOGIN_PROTECTION,
                ids::WEBHOOKS,
                ids::PAGE_SCRIPTS,
                ids::API_DISCOVERY,
                ids::FILE_SCAN,
                ids::CALLER,
                ids::ACCESS_CONTROL,
                ids::CSRF,
                ids::SECURITY_HEADERS,
                ids::BOT_PROTECTION,
                ids::ADAPTIVE
            ]
        );
        let r = b.response.as_ref().unwrap();
        assert_eq!(
            (r.body_mode, r.max_body_bytes, r.max_ratio),
            (ResponseBodyMode::Streamed, 2 << 20, 20)
        );
        let config = |id: &str| &b.extensions.iter().find(|e| e.plugin == id).unwrap().config;
        assert_eq!(
            config(ids::RESPONSE_DLP),
            &json!({"rules": [
                {"name": "cards", "detect": "cardNumber", "action": {"mask": {"keepLast": 4}}},
                {"name": "ids", "detect": {"pattern": {"regex": "EMP-[0-9]{6}", "maxLength": 256}}, "action": "block"}
            ], "leaks": {"stackTraces": true, "databaseErrors": true, "anyStatus": false, "action": "replace"}})
        );
        assert_eq!(
            config(ids::RATE_LIMIT_IDENTITY)["limits"]["per-user"]["jwtClaim"]["claim"],
            "sub"
        );
        assert_eq!(config(ids::GRAPHQL)["maxDepth"], 7);
        assert_eq!(config(ids::GRPC)["maxMessageBytes"], 1 << 20);
        assert_eq!(
            config(ids::AI_TRAFFIC)["promptInjection"],
            json!({"score": 4})
        );
        assert_eq!(config(ids::AI_TRAFFIC)["mcp"]["minVersion"], "2026-07-28");
        assert_eq!(
            config(ids::AI_TRAFFIC)["mcp"]["toolRules"],
            json!([{"name": "refunds", "tools": ["refund*"],
                    "require": [{"claim": "scope", "is": {"anyOf": ["refund"]}}]}])
        );
        assert_eq!(
            config(ids::WEBHOOKS)["endpoints"],
            json!([
                {"name": "code", "paths": ["/github"], "secret": "hooks", "keys": ["a", "b"],
                 "toleranceMs": 300_000, "block": true,
                 "signature": {"type": "header", "header": "x-hub-signature-256", "prefix": "sha256=",
                               "encoding": "hex", "hash": "sha256", "before": ""}},
                {"name": "own", "paths": ["/own/*"], "secret": "gone", "keys": ["a"],
                 "toleranceMs": 3_600_000, "block": false,
                 "signature": {"type": "header", "header": "x-sign", "prefix": "", "encoding": "base64",
                               "hash": "sha512", "timestampHeader": "x-time", "before": "{timestamp}."}}
            ])
        );
        assert_eq!(
            config(ids::PAGE_SCRIPTS),
            &json!({"pages": ["/checkout/*"], "requireIntegrity": true, "block": false, "scripts": [
                {"name": "card", "url": "https://js.example.com/v3/*"},
                {"name": "start", "sha256": ["47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="]}
            ]})
        );
        assert_eq!(config(ids::LLM_BUDGET), config(ids::LLM_USAGE));
        assert_eq!(
            config(ids::LLM_BUDGET)["budgets"],
            json!([
                {"name": "user", "key": {"claim": "sub"}, "tokens": 1000, "periodMs": 3_600_000, "block": true, "shared": false},
                {"name": "key", "key": {"header": "X-Api-Key"}, "tokens": 5, "periodMs": 86_400_000, "block": false, "shared": false}
            ])
        );
        assert_eq!(config(ids::ADAPTIVE)["enforce"], true);
        assert_eq!(
            config(ids::SECURITY_HEADERS),
            &json!({"set": {
                "strict-transport-security": "max-age=300; includeSubDomains",
                "x-content-type-options": "nosniff",
                "x-frame-options": "SAMEORIGIN"
            }, "remove": ["server"], "replace": false})
        );
        assert_eq!(config(ids::CALLER)["header"], "authorization");
        assert_eq!(
            config(ids::ACCESS_CONTROL),
            &json!({
                "rules": [{"name": "own", "path": "/users/{id}/*", "methods": [], "block": true,
                    "require": [
                        {"claim": "sub", "is": {"path": "id"}},
                        {"claim": "tenant", "is": {"field": {"name": "/tenant", "optional": true}}}
                    ],
                    "unless": [{"claim": "scope", "is": {"anyOf": ["admin"]}}]}],
                "enumeration": {"paths": ["/users/{id}"], "objects": 50, "periodMs": 600_000, "action": "block"}
            })
        );
        assert_eq!(config(ids::CSRF)["block"], true);
        assert_eq!(config(ids::FILE_SCAN), &json!({"block": false}));
        assert_eq!(b.file_scan_ms, 11_000);
        let bots = config(ids::BOT_PROTECTION);
        assert_eq!(
            (&bots["difficulty"], &bots["validSeconds"]),
            (&json!(17), &json!(1800))
        );
        assert_eq!(
            bots["rules"][1],
            json!({"name": "tools", "paths": [], "methods": [], "userAgents": [], "asns": [],
                   "signs": ["tool", "fakeBrowser"], "action": "challenge"})
        );
        assert_eq!(
            config(ids::LOGIN_PROTECTION),
            &json!({
                "endpoints": [{"name": "web", "path": "/login", "methods": ["POST"],
                               "failureStatuses": [401, 403], "failureLocations": []}],
                "perClient": {"failures": 10, "periodMs": 600_000, "action": "block"},
                "perAccount": {"failures": 20, "periodMs": 3_600_000, "action": {"score": 5}}
            })
        );
        assert_eq!(
            config(ids::GEO)["rules"][1]["asns"],
            json!([64496, 4_294_967_295_u32])
        );
        let warnings: Vec<_> = b.warnings.iter().map(|w| w.message.as_str()).collect();
        assert!(
            warnings.len() == 6
                && warnings[0].contains("tokenBudgets[user].distributed")
                && warnings[1].contains("category gone")
                && warnings[2].contains("no network database")
                && warnings[3].contains("no accountField")
                && warnings[4].contains("does not mount Secret gone")
                && warnings[5].contains("botProtection"),
            "{warnings:?}"
        );
    }

    #[test]
    fn incomplete_blocks_warn_and_disabled_blocks_are_silent() {
        let b = build(
            &settings(json!({
                "responseInspection": {"bodyMode": "buffered", "validation": {}, "dlp": {}},
                "protocols": {"grpc": {}, "ai": {}},
                "ipReputation": {"categories": {"tor": {"action": "block"}}}
            })),
            &Documents::default(),
        )
        .unwrap();
        assert!(b.extensions.is_empty());
        assert!(b.response.is_none());
        assert_eq!(b.warnings.len(), 5, "{:?}", b.warnings);
        let b = build(
            &settings(json!({
                "responseInspection": {"bodyMode": "buffered", "validation": {"enabled": false}, "dlp": {"enabled": false}},
                "protocols": {"graphql": {"enabled": false}, "grpc": {"enabled": false}, "websocket": {"enabled": false}, "ai": {"enabled": false}},
                "ipReputation": {"enabled": false}, "ddosProtection": {"enabled": false}
            })),
            &Documents::default(),
        )
        .unwrap();
        assert!(b.extensions.is_empty() && b.warnings.is_empty(), "{b:?}");
    }

    #[test]
    fn budgets_read_answers_without_holding_them_back() {
        let llm = |v: Value| {
            build(
                &settings(json!({"protocols": {"ai": {"llm": {"tokenBudgets": [v]}}}})),
                &Documents {
                    distributed: true,
                    ..Documents::default()
                },
            )
        };
        let b =
            llm(json!({"name": "a", "key": "clientIP", "tokens": 9, "distributed": true})).unwrap();
        assert!(b.warnings.is_empty(), "{:?}", b.warnings);
        assert_eq!(b.response.unwrap().body_mode, ResponseBodyMode::Streamed);
        assert_eq!(b.extensions[1].config["budgets"][0]["shared"], true);
        for wrong in [
            json!({"name": "a", "key": "claim", "claim": "sub", "tokens": 9}),
            json!({"name": "a", "key": "header", "tokens": 9}),
            json!({"name": "a", "key": "clientIP", "claim": "sub", "tokens": 9}),
        ] {
            let e = llm(wrong).unwrap_err();
            assert_eq!(
                e[0].pointer.as_deref(),
                Some("/protocols/ai/llm/tokenBudgets/0")
            );
        }
        let e = build(
            &settings(json!({"protocols": {"ai": {"mcp": {"toolRules": [
                {"name": "a", "tools": ["x"], "require": [{"claim": "scope", "values": ["x"]}]}]}}}})),
            &Documents::default(),
        )
        .unwrap_err();
        assert_eq!(e[0].pointer.as_deref(), Some("/protocols/ai/mcp/toolRules"));
    }

    #[test]
    fn wrong_values_are_errors_with_their_place() {
        let e = build(
            &settings(json!({
                "responseInspection": {"dlp": {"rules": [{"name": "a"}], "leaks": {}}},
                "protocols": {"websocket": {"maxMessageBytes": "1Gi"}},
                "ddosProtection": {"ratePercent": -1}
            })),
            &Documents::default(),
        )
        .unwrap_err();
        let at: Vec<_> = e.iter().filter_map(|d| d.pointer.as_deref()).collect();
        assert_eq!(
            at,
            [
                "/responseInspection/dlp/rules/0",
                "/responseInspection/bodyMode",
                "/protocols/websocket/maxMessageBytes",
                "/ddosProtection/ratePercent"
            ]
        );
    }

    #[test]
    fn key_sets_keep_signature_keys_and_refuse_private_ones() {
        let read = |v: Value| read_key_set(v.to_string().as_bytes());
        let rsa = json!({"kty": "RSA", "use": "sig", "n": "AQAB", "e": "AQAB"});
        let keys = read(json!({"keys": [
            rsa, {"kty": "RSA", "use": "enc", "n": "x", "e": "y"}, {"kty": "EC", "crv": "secp256k1"}
        ]}))
        .unwrap();
        assert_eq!(keys, [rsa]);
        for bad in [
            json!({"keys": []}),
            json!({"keys": [{"kty": "oct", "k": "c2VjcmV0"}]}),
            json!({"keys": [{"kty": "RSA", "n": "x", "e": "y", "d": "z"}]}),
            json!([]),
        ] {
            assert!(read(bad).is_err());
        }
    }

    #[test]
    fn gateways_that_miss_a_phase_are_named_with_the_field() {
        let mut ir = PolicyIr::with_defaults(fastwaf_core::Digest::sha256(b"x"));
        for p in [
            ids::RESPONSE_DLP,
            ids::ADAPTIVE,
            ids::WEBSOCKET,
            ids::GRPC,
            ids::WEBHOOKS,
        ] {
            ir.extensions.push(fastwaf_ir::ExtensionRef {
                plugin: p.into(),
                digest: fastwaf_core::Digest::sha256(p.as_bytes()),
            });
        }
        let plugins: Vec<String> = ir.extensions.iter().map(|e| e.plugin.clone()).collect();
        let fields =
            |g| -> Vec<&str> { unsupported(&plugins, g).into_iter().map(|x| x.0).collect() };
        assert!(fields(GatewayKind::Fastwaf).is_empty());
        assert_eq!(fields(GatewayKind::Istio), ["protocols.websocket"]);
        for g in [GatewayKind::Traefik, GatewayKind::ExternalAuth] {
            assert_eq!(
                fields(g),
                [
                    "responseInspection.dlp",
                    "ddosProtection",
                    "protocols.websocket",
                    "webhooks"
                ]
            );
        }
        let n = needs(&ir);
        assert!(n.request_body && n.response_headers && n.response_body);
    }
}
