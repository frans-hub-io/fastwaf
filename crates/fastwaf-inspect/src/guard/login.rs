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

use fastwaf_core::path_pattern::PathPattern;
use fastwaf_core::{
    CompileError, CompiledGuard, Feature, FieldValues, GuardDecision, GuardVisit, HeadFacts,
    LimitKey, PluginContext, Reason, RequestGuard, ResponseHead,
};
use fastwaf_ir::plugins::{
    LoginEndpointIr, LoginLimitIr, LoginProtectionIr, ReputationActionIr, ids,
};

use crate::guard::{Acting, invalid_rule, join, react, valid_tag};

/// The `login-protection` plugin.
pub struct LoginProtection;

const SHARDS: usize = 16;
const PER_SHARD: usize = 14_000;
/// Counters of the process.
pub const MAX_COUNTERS: usize = SHARDS * PER_SHARD;
/// Most accounts one login may name.
const MAX_ACCOUNTS: usize = 8;

/// One counter.
#[derive(Clone, Copy, Debug)]
struct Count {
    /// When it will have drained, in nanoseconds of the process clock.
    until: u64,
    period: u64,
    /// Hash of the limit and the route it belongs to.
    owner: u64,
}

impl Count {
    /// How much of its limit is used, in thousandths.
    fn used(&self, now: u64) -> u64 {
        self.until.saturating_sub(now) / (self.period / 1000).max(1)
    }
}

type Shard = HashMap<u64, Count>;

struct Table {
    start: Instant,
    keys: RandomState,
    shards: [Mutex<Shard>; SHARDS],
}

static TABLE: LazyLock<Table> = LazyLock::new(|| Table {
    start: Instant::now(),
    keys: RandomState::new(),
    shards: std::array::from_fn(|_| Mutex::default()),
});

/// Makes room: drops what has drained, else the emptier half of the counters of the owner that
/// has the most, so that a flood on one route leaves the counters of the others.
fn prune(shard: &mut Shard, now: u64) {
    shard.retain(|_, c| c.until > now);
    if shard.len() < PER_SHARD {
        return;
    }
    let mut owners: HashMap<u64, usize> = HashMap::new();
    for c in shard.values() {
        *owners.entry(c.owner).or_default() += 1;
    }
    let Some((&most, _)) = owners.iter().max_by_key(|(_, n)| **n) else {
        return;
    };
    let mut used: Vec<(u64, u64)> = shard
        .iter()
        .filter(|(_, c)| c.owner == most)
        .map(|(k, c)| (c.used(now), *k))
        .collect();
    let half = used.len() / 2;
    used.select_nth_unstable(half);
    for (_, k) in &used[..=half] {
        shard.remove(k);
    }
}

impl Table {
    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn with<T>(&self, key: u64, f: impl FnOnce(&mut Shard) -> T) -> T {
        let shard = &self.shards[key as usize % SHARDS];
        f(&mut shard.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Charges one failure at `now`, or says how long until there is room for one.
    fn charge(&self, key: u64, owner: u64, limit: Limit, now: u64) -> Result<(), Duration> {
        self.with(key, |shard| {
            let until = shard.get(&key).map_or(0, |c| c.until).max(now) + limit.step;
            if until > now + limit.period {
                return Err(Duration::from_nanos(until - now - limit.period));
            }
            if shard.len() >= PER_SHARD && !shard.contains_key(&key) {
                prune(shard, now);
            }
            let period = limit.period;
            shard.insert(
                key,
                Count {
                    until,
                    period,
                    owner,
                },
            );
            Ok(())
        })
    }

    fn give_back(&self, key: u64, limit: Limit) {
        self.with(key, |shard| {
            if let Some(c) = shard.get_mut(&key) {
                c.until = c.until.saturating_sub(limit.step);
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
    path: PathPattern,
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
            if e.methods.is_empty() {
                return Err(bad(format!("{}: needs a method", e.name)));
            }
            let path = PathPattern::parse(&e.path).map_err(|m| bad(format!("{}: {m}", e.name)))?;
            let new = |what: &str, l: &Option<LoginLimitIr>| {
                counter(&e.name, what, l.as_ref()).map_err(bad)
            };
            endpoints.push(Endpoint {
                client: new("client", &ir.per_client)?,
                account: new("account", &ir.per_account)?,
                total: new("endpoint", &ir.per_endpoint)?,
                path,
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
    /// Key of the client address; empty without one.
    client: Vec<u8>,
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
        let owner = table.keys.hash_one((&counter.id, &self.route));
        match table.charge(key, owner, counter.limit, table.now()) {
            Ok(()) => {
                self.charged.push((key, counter.limit));
                GuardDecision::Pass
            }
            Err(wait) => over(counter, wait),
        }
    }

    fn give_back(&mut self) {
        for (key, limit) in self.charged.drain(..) {
            TABLE.give_back(key, limit);
        }
    }
}

/// What happens to an attempt over the limit of `counter`.
fn over(counter: &Counter, wait: Duration) -> GuardDecision {
    match react(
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
    }
}

impl CompiledGuard for Compiled {
    fn honours_allow(&self) -> bool {
        false
    }

    fn visits(&self) -> bool {
        true
    }

    fn visit(&self, head: &HeadFacts<'_>) -> (GuardDecision, Option<Box<dyn GuardVisit>>) {
        let found = self.0.iter().position(|e| {
            e.path.restricts(&head.tx)
                && e.ir.methods.iter().any(|m| m.as_bytes() == head.tx.method)
        });
        let Some(endpoint) = found else {
            return (GuardDecision::Pass, None);
        };
        let mut attempt = Attempt {
            endpoints: Arc::clone(&self.0),
            endpoint,
            route: head.route.to_owned(),
            client: head
                .tx
                .client_ip
                .map(|ip| LimitKey::client_ip(ip).0.to_vec())
                .unwrap_or_default(),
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

impl GuardVisit for Attempt {
    fn wants_fields(&self) -> Vec<String> {
        self.endpoint()
            .filter(|e| e.account.is_some())
            .and_then(|e| e.ir.account_field.clone())
            .into_iter()
            .collect()
    }

    fn on_fields(&mut self, fields: &[FieldValues]) -> GuardDecision {
        let Some(FieldValues { values, complete }) = fields.first() else {
            return GuardDecision::Pass;
        };
        let endpoints = Arc::clone(&self.endpoints);
        let Some(e) = endpoints.get(self.endpoint) else {
            return GuardDecision::Pass;
        };
        let mut names: Vec<String> = Vec::new();
        for v in values {
            let v = v.trim().to_lowercase();
            if !v.is_empty() && !names.contains(&v) {
                names.push(v);
            }
        }
        if names.len() > MAX_ACCOUNTS || values.len() >= FieldValues::MAX {
            return e.account.as_ref().map_or(GuardDecision::Pass, |c| {
                over(c, Duration::from_nanos(c.limit.period))
            });
        }
        let client = self.client.clone();
        let mut decision = GuardDecision::Pass;
        // The backend may read any of several names, so each counts, for the client as well.
        for (i, name) in names.iter().enumerate() {
            decision = join(decision, self.charge(e.account.as_ref(), name.as_bytes()));
            if i > 0 && !client.is_empty() {
                decision = join(decision, self.charge(e.client.as_ref(), &client));
            }
        }
        if !*complete {
            // The backend may read what FastWAF cannot: these attempts count per client. The
            // first byte is in no name.
            let who = [&[0xff], &client[..]].concat();
            decision = join(decision, self.charge(e.account.as_ref(), &who));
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
            t.charge(1, 7, l, 100 * S).unwrap();
        }
        assert_eq!(t.charge(1, 7, l, 100 * S), Err(Duration::from_secs(10)));
        assert_eq!(t.charge(1, 7, l, 105 * S), Err(Duration::from_secs(5)));
        t.charge(1, 7, l, 110 * S).unwrap();
        assert!(t.charge(1, 7, l, 110 * S).is_err());
        t.give_back(1, l);
        t.charge(1, 7, l, 110 * S).unwrap();
        t.charge(17, 7, l, 110 * S).unwrap();
        for _ in 0..3 {
            t.charge(1, 7, l, 500 * S).unwrap();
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
            t.charge(0, 7, once, 1).unwrap();
        }
        for k in 1..=2 * PER_SHARD as u64 {
            t.charge(k * SHARDS as u64, 7, once, 1).unwrap();
        }
        let size = t.with(0, |s| s.len());
        assert!(size <= PER_SHARD, "{size}");
        assert_eq!(t.with(0, |s| s.get(&0).map(|c| c.until)), Some(90 * S + 1));
    }
    #[test]
    fn a_flood_on_one_route_leaves_the_counters_of_others() {
        let t = table();
        let short = Limit {
            step: S,
            period: 100 * S,
        };
        let long = Limit {
            step: 1000 * S,
            period: 86_400 * S,
        };
        for k in 0..100 {
            t.charge(k * SHARDS as u64, 1, short, 1).unwrap();
        }
        for k in 100..3 * PER_SHARD as u64 {
            t.charge(k * SHARDS as u64, 2, long, 1).unwrap();
        }
        let left = t.with(0, |s| s.values().filter(|c| c.owner == 1).count());
        assert_eq!(left, 100);
        assert!(t.with(0, |s| s.len()) <= PER_SHARD);
    }
}
