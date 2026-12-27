//! Token budgets of LLM APIs: a guard (`llm-budget`) refuses callers that used up their budget,
//! and a response processor (`llm-usage`) reads from the answers what they used.
//!
//! Periods are fixed and count from 1970-01-01 UTC, so all pods agree on them. An answer that
//! does not tell its usage is estimated: a client can ask a stream to leave it out.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use fastwaf_core::usage::{SharedUsage, UsageKey};
use fastwaf_core::{
    Caller, CompileError, CompiledGuard, CompiledResponseProcessor, Feature, GuardDecision,
    GuardHit, HeadFacts, InspectError, LimitKey, PluginContext, Reason, RequestGuard, ResponseHead,
    ResponseNeeds, ResponseOutput, ResponseProcessor, ResponseSession, TxView,
};
use fastwaf_ir::plugins::{BudgetIr, BudgetKeyIr, LlmBudgetIr, ids};
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::endpoints::Endpoints;
use crate::guard::{invalid_rule, join};
use crate::token::{credential, single};

/// Most tokens one request counts for: a declared length is no proof of a length.
const MAX_CHARGE: u64 = 1 << 32;

/// The `llm-budget` plugin.
pub struct Budgets;
/// The `llm-usage` plugin.
pub struct Usage;

/// Longest answer, or line of a stream, that is read for its usage.
const MAX_TEXT: usize = 4 * 1024 * 1024;
/// Bytes of text that count as one token when an answer does not tell.
const BYTES_PER_TOKEN: u64 = 4;
const SHARDS: usize = 16;
/// Counters one shard remembers.
const COUNTERS: usize = 16_000;

struct Counter {
    /// End of its period in milliseconds since 1970.
    until: u64,
    used: u64,
}

struct Table {
    keys: RandomState,
    shards: [Mutex<HashMap<u64, Counter>>; SHARDS],
}

static TABLE: LazyLock<Table> = LazyLock::new(|| Table {
    keys: RandomState::new(),
    shards: std::array::from_fn(|_| Mutex::default()),
});

fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    u64::try_from(since.unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
}

impl Table {
    fn used(&self, key: &UsageKey) -> u64 {
        let hash = self.keys.hash_one(key);
        let shard = self.shards[hash as usize % SHARDS]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        shard.get(&hash).map_or(0, |c| c.used)
    }

    fn add(&self, key: &UsageKey, amount: u64, now: u64) {
        let hash = self.keys.hash_one(key);
        let mut shard = self.shards[hash as usize % SHARDS]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if shard.len() >= COUNTERS && !shard.contains_key(&hash) {
            shard.retain(|_, c| c.until > now);
            if shard.len() >= COUNTERS {
                // Forgets the half that used least.
                let mut used: Vec<(u64, u64)> = shard.iter().map(|(k, c)| (c.used, *k)).collect();
                let half = used.len() / 2;
                used.select_nth_unstable(half);
                for (_, k) in &used[..=half] {
                    shard.remove(k);
                }
            }
        }
        let c = shard.entry(hash).or_insert(Counter {
            until: key.period.saturating_add(1).saturating_mul(key.period_ms),
            used: 0,
        });
        c.used = c.used.saturating_add(amount);
    }
}

struct Compiled {
    paths: Endpoints,
    budgets: Vec<BudgetIr>,
    scope: String,
    shared: Option<Arc<dyn SharedUsage>>,
}

fn compile(plugin: &'static str, cx: &PluginContext<'_>) -> Result<Arc<Compiled>, CompileError> {
    let bad = |m: String| invalid_rule(plugin, m);
    let mut ir: LlmBudgetIr =
        serde_json::from_value(cx.config().clone()).map_err(|e| bad(e.to_string()))?;
    if ir.budgets.is_empty() {
        return Err(bad("no budgets".into()));
    }
    for b in &mut ir.budgets {
        if b.tokens == 0 || b.period_ms == 0 {
            return Err(bad(format!("{}: needs tokens and a period", b.name)));
        }
        if let BudgetKeyIr::Header(h) = &mut b.key {
            h.make_ascii_lowercase();
        }
    }
    // A budget that refuses decides before one that only records.
    ir.budgets.sort_by_key(|b| !b.block);
    Ok(Arc::new(Compiled {
        paths: Endpoints::new(&ir.paths).map_err(bad)?,
        budgets: ir.budgets,
        scope: cx.scope.to_owned(),
        shared: cx.usage.cloned(),
    }))
}

fn hit(b: &BudgetIr) -> GuardHit {
    GuardHit {
        rule: format!("{}.{}", ids::LLM_BUDGET, b.name),
        family: ids::LLM_BUDGET,
        score: 0,
        tag: None,
    }
}

impl Compiled {
    fn covers(&self, tx: &TxView<'_>) -> bool {
        self.paths.covers(tx)
    }

    /// The counter of the caller. Without the claim or header its address counts.
    fn key(&self, b: &BudgetIr, tx: &TxView<'_>, now: u64) -> UsageKey {
        let tagged = |tag: u8, parts: &[&[u8]]| {
            let mut out = vec![tag];
            for p in parts {
                out.extend((p.len() as u64).to_be_bytes());
                out.extend_from_slice(p);
            }
            Bytes::from(out)
        };
        let named = match &b.key {
            BudgetKeyIr::ClientIp => None,
            BudgetKeyIr::Header(h) => single(tx.headers, h)
                .map(|v| credential(h, v))
                .filter(|v| !v.is_empty())
                .map(|v| tagged(b'h', &[&v])),
            BudgetKeyIr::Claim(name) => tx
                .caller
                .filter(|c| matches!(c, Caller::Verified(_)))
                .and_then(|c| {
                    let value = c.texts(name).into_iter().next()?;
                    let issuer = c.texts("iss").into_iter().next().unwrap_or_default();
                    Some(tagged(b'c', &[issuer.as_bytes(), value.as_bytes()]))
                }),
        };
        UsageKey {
            scope: self.scope.clone(),
            budget: b.name.clone(),
            caller: named.unwrap_or_else(|| {
                tx.client_ip
                    .map_or_else(|| tagged(b'?', &[]), |ip| LimitKey::client_ip(ip).0)
            }),
            period: now / b.period_ms,
            period_ms: b.period_ms,
        }
    }

    fn check(&self, head: &HeadFacts<'_>, now: u64) -> GuardDecision {
        if !self.covers(&head.tx) {
            return GuardDecision::Pass;
        }
        let mut decision = GuardDecision::Pass;
        for b in &self.budgets {
            // Nobody can tell which of several keys the backend takes.
            let repeated = matches!(&b.key, BudgetKeyIr::Header(h)
                if head.tx.headers.count(h.as_bytes()) > 1);
            if repeated && b.block {
                return GuardDecision::Deny {
                    hit: hit(b),
                    reason: Reason::ProtocolViolation,
                    code: "llm.key",
                    retry_after: None,
                };
            }
            let key = self.key(b, &head.tx, now);
            let shared = self
                .shared
                .as_ref()
                .filter(|_| b.shared)
                .and_then(|s| s.total(&key));
            if TABLE.used(&key).max(shared.unwrap_or(0)) < b.tokens {
                continue;
            }
            let hit = hit(b);
            if b.block {
                return GuardDecision::Deny {
                    hit,
                    reason: Reason::RateLimited,
                    code: "llm.budget",
                    retry_after: Some(Duration::from_millis(b.period_ms - now % b.period_ms)),
                };
            }
            decision = join(decision, GuardDecision::Note(vec![hit]));
        }
        decision
    }

    fn charge(&self, keys: &[UsageKey], tokens: u64) {
        let tokens = tokens.min(MAX_CHARGE);
        let now = now_ms();
        for (b, key) in self.budgets.iter().zip(keys) {
            TABLE.add(key, tokens, now);
            if let Some(s) = self.shared.as_ref().filter(|_| b.shared) {
                s.add(key, tokens);
            }
        }
    }
}

impl RequestGuard for Budgets {
    fn id(&self) -> &'static str {
        ids::LLM_BUDGET
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        compile(ids::LLM_BUDGET, cx).map(|c| Box::new(Guard(c)) as Box<dyn CompiledGuard>)
    }
}

struct Guard(Arc<Compiled>);

impl CompiledGuard for Guard {
    fn check(&self, head: &HeadFacts<'_>) -> GuardDecision {
        self.0.check(head, now_ms())
    }

    fn honours_allow(&self) -> bool {
        false
    }
}

impl ResponseProcessor for Usage {
    fn id(&self) -> &'static str {
        ids::LLM_USAGE
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledResponseProcessor>, CompileError> {
        compile(ids::LLM_USAGE, cx)
            .map(|c| Box::new(Processor(c)) as Box<dyn CompiledResponseProcessor>)
    }
}

struct Processor(Arc<Compiled>);

impl CompiledResponseProcessor for Processor {
    fn needs(&self) -> ResponseNeeds {
        ResponseNeeds {
            body: true,
            edits: false,
        }
    }

    fn begin(&self) -> Box<dyn ResponseSession> {
        Box::new(Session {
            of: Arc::clone(&self.0),
            keys: Vec::new(),
            asked: 0,
            read: Reader::default(),
        })
    }
}

struct Session {
    of: Arc<Compiled>,
    /// Counters to charge, in the order of the budgets; empty when nothing is to be charged.
    keys: Vec<UsageKey>,
    /// Bytes of the request.
    asked: u64,
    read: Reader,
}

impl Session {
    fn charge(&mut self) {
        let keys = std::mem::take(&mut self.keys);
        if !keys.is_empty() {
            self.of.charge(&keys, self.read.tokens(self.asked));
        }
    }
}

impl ResponseSession for Session {
    fn on_headers(
        &mut self,
        head: &ResponseHead<'_>,
        tx: &TxView<'_>,
        _: &mut ResponseOutput,
    ) -> Result<bool, InspectError> {
        if !self.of.covers(tx) || !(200..300).contains(&head.status) {
            return Ok(false);
        }
        let now = now_ms();
        self.keys = self
            .of
            .budgets
            .iter()
            .map(|b| self.of.key(b, tx, now))
            .collect();
        self.asked = tx
            .headers
            .first(b"content-length")
            .and_then(|v| std::str::from_utf8(v).ok()?.trim().parse().ok())
            .unwrap_or(0)
            .max(tx.body_bytes);
        self.read.events = head
            .headers
            .first(b"content-type")
            .is_some_and(|v| v.to_ascii_lowercase().starts_with(b"text/event-stream"));
        Ok(true)
    }

    fn on_body(
        &mut self,
        window: &[u8],
        end: bool,
        _: &TxView<'_>,
        _: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        self.read.feed(window, end);
        if end {
            self.charge();
        }
        Ok(())
    }
}

impl Drop for Session {
    /// The client or the backend went away: what was made until then counts.
    fn drop(&mut self) {
        self.charge();
    }
}

/// Finds the usage in an answer.
#[derive(Default)]
struct Reader {
    /// The answer is a stream of events.
    events: bool,
    /// The answer, or the line of a stream that is not complete.
    text: Vec<u8>,
    /// The line or answer is too long to be read.
    skip: bool,
    bytes: u64,
    /// Events with data.
    parts: u64,
    /// The answer came to its end.
    ended: bool,
    found: Option<Found>,
}

#[derive(Clone, Copy, Default)]
struct Found {
    input: u64,
    output: u64,
    total: u64,
}

impl Reader {
    fn feed(&mut self, mut data: &[u8], end: bool) {
        self.bytes = self.bytes.saturating_add(data.len() as u64);
        if self.events {
            while let Some(i) = data.iter().position(|b| matches!(b, b'\n' | b'\r')) {
                self.keep(&data[..i]);
                self.line();
                data = &data[i + 1..];
            }
        }
        self.keep(data);
        if !end {
            return;
        }
        self.ended = true;
        if self.events {
            self.line();
        } else if !self.skip {
            let text = std::mem::take(&mut self.text);
            self.look(&text);
        }
    }

    fn keep(&mut self, data: &[u8]) {
        if self.skip || self.text.len() + data.len() > MAX_TEXT {
            self.skip = true;
            self.text = Vec::new();
        } else {
            self.text.extend_from_slice(data);
        }
    }

    fn line(&mut self) {
        let mut line = std::mem::take(&mut self.text);
        if std::mem::take(&mut self.skip) {
            self.parts += 1;
        } else if let Some(data) = line.strip_prefix(b"data:") {
            self.parts += 1;
            // Most events of a stream say nothing about usage.
            if data.windows(5).any(|w| w == b"usage") {
                self.look(data);
            }
        }
        line.clear();
        self.text = line;
    }

    fn look(&mut self, json: &[u8]) {
        let Ok(a) = serde_json::from_slice::<Answer>(json) else {
            return;
        };
        let inner = [a.message, a.response]
            .into_iter()
            .flatten()
            .filter_map(Maybe::get)
            .filter_map(|i| i.usage);
        for u in a.usage.into_iter().chain(a.usage_metadata).chain(inner) {
            if let Maybe::Is(u) = u {
                let n = |v: Option<Maybe<u64>>| v.and_then(Maybe::get).unwrap_or(0);
                let input = n(u.prompt_tokens).max(
                    n(u.input_tokens)
                        .saturating_add(n(u.cache_creation_input_tokens))
                        .saturating_add(n(u.cache_read_input_tokens)),
                );
                let input = input.max(n(u.prompt_token_count));
                let output = n(u.completion_tokens)
                    .max(n(u.output_tokens))
                    .max(n(u.candidates_token_count).saturating_add(n(u.thoughts_token_count)));
                let total = n(u.total_tokens).max(n(u.total_token_count));
                let f = self.found.get_or_insert_default();
                // The events of one stream repeat growing numbers.
                f.input = f.input.max(input);
                f.output = f.output.max(output);
                f.total = f.total.max(total);
            }
        }
    }

    /// What the request used; `asked`: bytes of the request.
    fn tokens(&self, asked: u64) -> u64 {
        match self.found {
            // The last events tell the whole usage; a client can leave before them.
            Some(f) if self.events && !self.ended => {
                let output = f.output.max(self.parts);
                f.total.max(f.input.saturating_add(output))
            }
            Some(f) => f.total.max(f.input.saturating_add(f.output)),
            None if self.events => (asked / BYTES_PER_TOKEN).saturating_add(self.parts),
            None => asked.saturating_add(self.bytes) / BYTES_PER_TOKEN,
        }
    }
}

/// A value of the expected type, or any other.
#[derive(Deserialize)]
#[serde(untagged)]
enum Maybe<T> {
    Is(T),
    Other(IgnoredAny),
}

impl<T> Maybe<T> {
    fn get(self) -> Option<T> {
        match self {
            Maybe::Is(v) => Some(v),
            Maybe::Other(_) => None,
        }
    }
}

#[derive(Deserialize)]
struct Answer {
    usage: Option<Maybe<Counts>>,
    #[serde(rename = "usageMetadata")]
    usage_metadata: Option<Maybe<Counts>>,
    message: Option<Maybe<Inner>>,
    response: Option<Maybe<Inner>>,
}

#[derive(Deserialize)]
struct Inner {
    usage: Option<Maybe<Counts>>,
}

#[derive(Deserialize)]
struct Counts {
    prompt_tokens: Option<Maybe<u64>>,
    completion_tokens: Option<Maybe<u64>>,
    total_tokens: Option<Maybe<u64>>,
    input_tokens: Option<Maybe<u64>>,
    output_tokens: Option<Maybe<u64>>,
    cache_creation_input_tokens: Option<Maybe<u64>>,
    cache_read_input_tokens: Option<Maybe<u64>>,
    #[serde(rename = "promptTokenCount")]
    prompt_token_count: Option<Maybe<u64>>,
    #[serde(rename = "candidatesTokenCount")]
    candidates_token_count: Option<Maybe<u64>>,
    #[serde(rename = "thoughtsTokenCount")]
    thoughts_token_count: Option<Maybe<u64>>,
    #[serde(rename = "totalTokenCount")]
    total_token_count: Option<Maybe<u64>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(events: bool, parts: &[&str], asked: u64) -> u64 {
        let mut r = Reader {
            events,
            ..Reader::default()
        };
        for (i, p) in parts.iter().enumerate() {
            r.feed(p.as_bytes(), i + 1 == parts.len());
        }
        r.tokens(asked)
    }

    #[test]
    fn answers_of_the_common_apis() {
        for (body, tokens) in [
            (
                r#"{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#,
                15,
            ),
            (
                r#"{"content":[{"input":{"usage":{"input_tokens":1}}}],"usage":{"input_tokens":3,"cache_read_input_tokens":100,"output_tokens":7}}"#,
                110,
            ),
            (
                r#"{"candidates":[],"usageMetadata":{"promptTokenCount":4,"candidatesTokenCount":6,"thoughtsTokenCount":10,"totalTokenCount":20}}"#,
                20,
            ),
            (r#"{"usage":{"input_tokens":"many","output_tokens":-1}}"#, 0),
        ] {
            assert_eq!(read(false, &[body], 1000), tokens, "{body}");
        }
        assert_eq!(read(false, &[&"x".repeat(400)], 400), 200);
    }

    #[test]
    fn streams_in_any_parts() {
        let claude = "event: message_start\r\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\r\n\r\ndata: {\"delta\":{\"text\":\"a\"}}\n\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":15}}\n\n";
        assert_eq!(read(true, &[claude], 0), 40);
        for cut in 1..claude.len() {
            assert_eq!(
                read(true, &[&claude[..cut], &claude[cut..]], 0),
                40,
                "{cut}"
            );
        }
        let responses = "data: {\"type\":\"response.completed\",\"response\":{\"output\":[],\"usage\":{\"input_tokens\":2,\"output_tokens\":3,\"total_tokens\":5}}}";
        assert_eq!(read(true, &[responses], 0), 5);
        let silent =
            "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}],\"usage\":null}\n\n".repeat(30);
        assert_eq!(read(true, &[&silent], 40), 40);
    }

    #[test]
    fn a_full_table_keeps_the_callers_that_used_most() {
        let t = Table {
            keys: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::default()),
        };
        let key = |n: u64| UsageKey {
            scope: "a/b".into(),
            budget: "x".into(),
            caller: Bytes::copy_from_slice(&n.to_be_bytes()),
            period: 1,
            period_ms: 1000,
        };
        t.add(&key(0), 1_000_000, 0);
        for n in 1..=(SHARDS * COUNTERS * 2) as u64 {
            t.add(&key(n), 1, 0);
        }
        assert_eq!(t.used(&key(0)), 1_000_000);
        assert!(t.shards.iter().all(|s| s.lock().unwrap().len() <= COUNTERS));
    }
}
