//! Login protection (`login-protection`): counts failed logins per client, per account and per
//! login endpoint, and acts once a counter is used up.
//!
//! An attempt is charged before it is forwarded and given back when the backend accepts it, so
//! attempts sent at the same time cannot pass a limit together. One without an answer stays
//! charged. Attempts over a limit are not charged: a client that stops is let in again as the
//! counter drains, evenly over the period.
//!
//! Counters are per pod and in memory, in one table of all policies with at most
//! [`MAX_COUNTERS`] entries, and survive snapshot updates. Keys are hashes with a secret of the
//! process; an account name is never kept or logged.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use fastwaf_core::{
    CompileError, CompiledGuard, Feature, GuardDecision, GuardVisit, HeadFacts, LimitKey,
    PluginContext, Reason, RequestGuard, ResponseHead,
};
use fastwaf_ir::plugins::{
    LoginEndpointIr, LoginLimitIr, LoginProtectionIr, ReputationActionIr, ids,
};

use crate::guard::{Acting, invalid_rule, react, valid_tag};

/// The `login-protection` plugin.
pub struct LoginProtection;

const SHARDS: usize = 16;
const PER_SHARD: usize = 14_000;
/// Counters of the process.
pub const MAX_COUNTERS: usize = SHARDS * PER_SHARD;
/// Longest account name that counts, in bytes.
const MAX_ACCOUNT: usize = 256;

/// When each counter will have drained, in nanoseconds of the process clock.
struct Table {
    start: Instant,
    keys: RandomState,
    shards: [Mutex<HashMap<u64, u64>>; SHARDS],
}

static TABLE: LazyLock<Table> = LazyLock::new(|| Table {
    start: Instant::now(),
    keys: RandomState::new(),
    shards: std::array::from_fn(|_| Mutex::default()),
});

/// Makes room: drops what has drained, else the half that drains first.
fn prune(shard: &mut HashMap<u64, u64>, now: u64) {
    shard.retain(|_, until| *until > now);
    if shard.len() >= PER_SHARD {
        let sum: u128 = shard.values().map(|v| u128::from(*v)).sum();
        let mean = u64::try_from(sum / shard.len() as u128).unwrap_or(u64::MAX);
        shard.retain(|_, until| *until > mean);
    }
}

impl Table {
    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn with<T>(&self, key: u64, f: impl FnOnce(&mut HashMap<u64, u64>) -> T) -> T {
        let shard = &self.shards[key as usize % SHARDS];
        f(&mut shard.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Charges one failure at `now`, or says how long until there is room for one.
    fn charge(&self, key: u64, limit: Limit, now: u64) -> Result<(), Duration> {
        self.with(key, |shard| {
            let until = shard.get(&key).copied().unwrap_or(0).max(now) + limit.step;
            if until > now + limit.period {
                return Err(Duration::from_nanos(until - now - limit.period));
            }
            if shard.len() >= PER_SHARD && !shard.contains_key(&key) {
                prune(shard, now);
            }
            shard.insert(key, until);
            Ok(())
        })
    }

    fn give_back(&self, key: u64, limit: Limit) {
        self.with(key, |shard| {
            if let Some(until) = shard.get_mut(&key) {
                *until = until.saturating_sub(limit.step);
            }
        });
    }
}

/// `period` holds `period / step` failures.
#[derive(Clone, Copy, Debug)]
struct Limit {
    step: u64,
    period: u64,
}

/// A limit with what happens over it.
struct Counter {
    id: String,
    limit: Limit,
    action: ReputationActionIr,
}

struct Endpoint {
    ir: LoginEndpointIr,
    client: Option<Counter>,
    account: Option<Counter>,
    total: Option<Counter>,
}

struct Compiled(Arc<Vec<Endpoint>>);

impl Acting for Counter {
    fn id(&self) -> &str {
        &self.id
    }

    fn action(&self) -> &ReputationActionIr {
        &self.action
    }
}

fn counter(name: &str, what: &str, ir: Option<&LoginLimitIr>) -> Result<Option<Counter>, String> {
    let Some(ir) = ir else { return Ok(None) };
    let period = ir.period_ms.saturating_mul(1_000_000);
    let step = period / u64::from(ir.failures.max(1));
    if ir.failures == 0 || step == 0 || period > 86_400_000_000_000 {
        return Err(format!(
            "{name}: {what} needs failures and a period up to a day"
        ));
    }
    if matches!(&ir.action, ReputationActionIr::Tag(t) if !valid_tag(t)) {
        return Err(format!("{name}: {what} has no valid tag"));
    }
    Ok(Some(Counter {
        id: format!("{}.{name}.{what}", ids::LOGIN_PROTECTION),
        limit: Limit { step, period },
        action: ir.action.clone(),
    }))
}

impl RequestGuard for LoginProtection {
    fn id(&self) -> &'static str {
        ids::LOGIN_PROTECTION
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        let bad = |m: String| invalid_rule(ids::LOGIN_PROTECTION, m);
        let ir: LoginProtectionIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| bad(e.to_string()))?;
        let mut endpoints = Vec::with_capacity(ir.endpoints.len());
        for e in ir.endpoints {
            if !e.path.starts_with('/') || e.methods.is_empty() {
                return Err(bad(format!("{}: needs a path and a method", e.name)));
            }
            let new = |what: &str, l: &Option<LoginLimitIr>| {
                counter(&e.name, what, l.as_ref()).map_err(bad)
            };
            endpoints.push(Endpoint {
                client: new("client", &ir.per_client)?,
                account: new("account", &ir.per_account)?,
                total: new("endpoint", &ir.per_endpoint)?,
                ir: e,
            });
        }
        Ok(Box::new(Compiled(Arc::new(endpoints))))
    }
}

/// One login attempt.
struct Attempt {
    endpoints: Arc<Vec<Endpoint>>,
    endpoint: usize,
    route: String,
    charged: Vec<(u64, Limit)>,
}

impl Attempt {
    fn endpoint(&self) -> Option<&Endpoint> {
        self.endpoints.get(self.endpoint)
    }

    /// Charges `counter` for `who`; the decision when it is used up.
    fn charge(&mut self, counter: Option<&Counter>, who: &[u8]) -> GuardDecision {
        let Some(counter) = counter else {
            return GuardDecision::Pass;
        };
        let table = &*TABLE;
        let key = table.keys.hash_one((&counter.id, &self.route, who));
        match table.charge(key, counter.limit, table.now()) {
            Ok(()) => {
                self.charged.push((key, counter.limit));
                GuardDecision::Pass
            }
            Err(wait) => match react(
                std::iter::once(counter),
                ids::LOGIN_PROTECTION,
                Reason::LoginProtection,
                "login-protection.block",
            ) {
                GuardDecision::Deny {
                    hit, reason, code, ..
                } => GuardDecision::Deny {
                    hit,
                    reason,
                    code,
                    retry_after: Some(wait),
                },
                other => other,
            },
        }
    }

    fn give_back(&mut self) {
        for (key, limit) in self.charged.drain(..) {
            TABLE.give_back(key, limit);
        }
    }
}

/// Adds the hits of `more`; a refusal wins.
fn join(a: GuardDecision, b: GuardDecision) -> GuardDecision {
    match (a, b) {
        (GuardDecision::Pass, b) => b,
        (a, GuardDecision::Pass) => a,
        (GuardDecision::Note(mut a), GuardDecision::Note(b)) => {
            a.extend(b);
            GuardDecision::Note(a)
        }
        (a @ GuardDecision::Deny { .. }, _) => a,
        (_, b) => b,
    }
}

impl CompiledGuard for Compiled {
    fn visits(&self) -> bool {
        true
    }

    fn visit(&self, head: &HeadFacts<'_>) -> (GuardDecision, Option<Box<dyn GuardVisit>>) {
        let found = self.0.iter().position(|e| {
            e.ir.path.as_bytes() == head.tx.path
                && e.ir.methods.iter().any(|m| m.as_bytes() == head.tx.method)
        });
        let Some(endpoint) = found else {
            return (GuardDecision::Pass, None);
        };
        let mut attempt = Attempt {
            endpoints: Arc::clone(&self.0),
            endpoint,
            route: head.route.to_owned(),
            charged: Vec::new(),
        };
        let e = &self.0[endpoint];
        let mut decision = GuardDecision::Pass;
        if let Some(ip) = head.tx.client_ip {
            decision = attempt.charge(e.client.as_ref(), &LimitKey::client_ip(ip).0);
        }
        if !matches!(decision, GuardDecision::Deny { .. }) {
            decision = join(decision, attempt.charge(e.total.as_ref(), b""));
        }
        if matches!(decision, GuardDecision::Deny { .. }) {
            attempt.give_back();
            return (decision, None);
        }
        (decision, Some(Box::new(attempt)))
    }
}

/// How an account is counted: without the differences most logins ignore.
fn account(name: &[u8]) -> Option<String> {
    let name = String::from_utf8_lossy(name);
    let name = name.trim();
    (!name.is_empty() && name.len() <= MAX_ACCOUNT).then(|| name.to_lowercase())
}

impl GuardVisit for Attempt {
    fn wants_body(&self) -> bool {
        self.endpoint()
            .is_some_and(|e| e.account.is_some() && e.ir.account_field.is_some())
    }

    fn on_body(&mut self, fields: &[(&[u8], &[u8])]) -> GuardDecision {
        let endpoints = Arc::clone(&self.endpoints);
        let Some(e) = endpoints.get(self.endpoint) else {
            return GuardDecision::Pass;
        };
        let Some(field) = &e.ir.account_field else {
            return GuardDecision::Pass;
        };
        let bare = |n: &[u8]| {
            n.strip_prefix(b"/").unwrap_or(n) == field.trim_start_matches('/').as_bytes()
        };
        // A repeated field may be read either way by the backend, so each name counts.
        let mut names: Vec<String> = fields
            .iter()
            .filter(|(n, _)| bare(n))
            .filter_map(|(_, v)| account(v))
            .take(4)
            .collect();
        names.sort_unstable();
        names.dedup();
        let mut decision = GuardDecision::Pass;
        for name in names {
            decision = join(decision, self.charge(e.account.as_ref(), name.as_bytes()));
        }
        decision
    }

    fn on_response(&mut self, head: &ResponseHead<'_>, _documented: Option<bool>) {
        let failed = self.endpoint().is_some_and(|e| {
            e.ir.failure_statuses.contains(&head.status)
                || head.headers.first(b"location").is_some_and(|to| {
                    e.ir.failure_locations
                        .iter()
                        .any(|p| match p.strip_suffix('*') {
                            Some(p) => to.starts_with(p.as_bytes()),
                            None => to == p.as_bytes(),
                        })
                })
        });
        if !failed {
            self.give_back();
        }
    }

    fn on_refused(&mut self) {
        self.give_back();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    fn table() -> Table {
        Table {
            start: Instant::now(),
            keys: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::default()),
        }
    }

    #[test]
    fn a_counter_drains_evenly() {
        let (t, l) = (
            table(),
            Limit {
                step: 10 * S,
                period: 30 * S,
            },
        );
        for _ in 0..3 {
            t.charge(1, l, 100 * S).unwrap();
        }
        assert_eq!(t.charge(1, l, 100 * S), Err(Duration::from_secs(10)));
        assert_eq!(t.charge(1, l, 105 * S), Err(Duration::from_secs(5)));
        t.charge(1, l, 110 * S).unwrap();
        assert!(t.charge(1, l, 110 * S).is_err());
        t.give_back(1, l);
        t.charge(1, l, 110 * S).unwrap();
        t.charge(17, l, 110 * S).unwrap();
        for _ in 0..3 {
            t.charge(1, l, 500 * S).unwrap();
        }
    }

    #[test]
    fn a_full_table_keeps_the_counters_that_matter() {
        let t = table();
        let once = Limit {
            step: S,
            period: 100 * S,
        };
        for _ in 0..90 {
            t.charge(0, once, 1).unwrap();
        }
        for k in 1..=2 * PER_SHARD as u64 {
            t.charge(k * SHARDS as u64, once, 1).unwrap();
        }
        let size = t.with(0, |s| s.len());
        assert!(size <= PER_SHARD, "{size}");
        assert_eq!(t.with(0, |s| s.get(&0).copied()), Some(90 * S + 1));
    }
}
