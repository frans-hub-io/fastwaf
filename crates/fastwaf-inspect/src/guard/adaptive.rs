//! Adaptive layer-7 protection (`adaptive-protection`).
//!
//! Each route has a baseline of its request rate and response time, a slow average of normal
//! seconds; seconds under suspicion do not feed it. A route is under attack when its rate is far
//! above the baseline and the backend shows distress as well: slow responses, mostly 5xx, or no
//! responses. A rate that the backend copes with is never shed.
//!
//! The reaction has stages. It goes up one stage at a time and comes down after
//! [`CALM_SECONDS`] calm seconds:
//!
//! 1. [`Stage::Watch`]: the rate is high; one finding a second, nothing is shed;
//! 2. [`Stage::Clients`]: a client over [`CLIENT_SHARE`] of the normal traffic is shed;
//! 3. [`Stage::Route`]: also everything over the baseline times `ratePercent` is shed.
//!
//! Without `enforce` the stages only leave findings, at most [`NOTES_PER_SECOND`] per route and
//! second. State is per pod and in memory; it survives snapshot updates that leave the settings
//! as they are.
//!
//! Memory: at most [`MAX_ROUTES`] routes, and a fixed table of client counters for a route that
//! sheds. Two clients can share a counter, so the table is read as the smaller of two.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompileError, CompiledGuard, Diagnostic, Feature, GuardDecision, GuardHit, HeadFacts,
    PluginContext, Reason, RequestGuard,
};
use fastwaf_ir::plugins::{AdaptiveIr, ids};

use crate::guard::Shared;

/// Routes with a baseline of their own; others share one.
pub const MAX_ROUTES: usize = 4096;
/// Calm seconds before a stage is left.
pub const CALM_SECONDS: u32 = 10;
/// Seconds of distress in one stage before the next one.
pub const ESCALATE_SECONDS: u32 = 3;
/// One client may use this part of the baseline rate (one twentieth).
pub const CLIENT_SHARE: f64 = 0.05;
/// Requests per second a client may always make.
pub const CLIENT_MIN: u32 = 5;
/// Findings per route and second.
pub const NOTES_PER_SECOND: u32 = 5;
/// Client counters per route.
const SLOTS: usize = 2048;
/// Idle seconds that are accounted for one by one.
const MAX_GAP: u64 = 60;
/// Responses in a second that make its response time count.
const MIN_SAMPLES: u32 = 5;

/// The `adaptive-protection` plugin.
pub struct AdaptiveProtection;

/// The reaction of a route.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Nothing unusual.
    #[default]
    Normal,
    /// The rate is far above the baseline.
    Watch,
    /// Clients over their share are shed.
    Clients,
    /// The route is held to its budget.
    Route,
}

/// What to do with one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Let it pass.
    Pass,
    /// Let it pass and record the stage.
    Note(Stage),
    /// Refuse it.
    Shed(Stage),
}

#[derive(Default)]
struct Route {
    second: u64,
    requests: u32,
    admitted: u32,
    responses: u32,
    failures: u32,
    latency: Duration,
    notes: u32,
    /// Averages per second; valid after `learned` seconds.
    rate: f64,
    latency_ms: f64,
    learned: u32,
    stage: Stage,
    distressed: u32,
    calm: u32,
    clients: Vec<u32>,
}

/// The routes of one configuration.
pub struct Protection {
    ir: AdaptiveIr,
    base: Instant,
    hash: [RandomState; 2],
    routes: Mutex<HashMap<String, Arc<Mutex<Route>>>>,
}

static STATES: Shared<Protection> = Shared::new();

impl Route {
    /// Judges the second that ended.
    fn close(&mut self, ir: &AdaptiveIr) {
        let rate = f64::from(self.requests);
        let percent = |v: u32| f64::from(v) / 100.0;
        let learned = self.learned >= ir.learning_seconds;
        let high = learned
            && self.requests >= ir.min_requests_per_second
            && rate > self.rate * percent(ir.rate_percent);
        let latency = (self.responses > 0)
            .then(|| self.latency.as_secs_f64() * 1000.0 / f64::from(self.responses));
        let slow = self.responses >= MIN_SAMPLES
            && self.latency_ms > 0.0
            && latency.is_some_and(|l| l > self.latency_ms * percent(ir.latency_percent));
        let failing = self.responses >= MIN_SAMPLES && self.failures * 2 > self.responses;
        let silent = self.admitted >= MIN_SAMPLES * 2 && self.responses * 4 < self.admitted;
        let distress = high && (slow || failing || silent);
        if high {
            self.calm = 0;
            self.distressed = if distress { self.distressed + 1 } else { 0 };
            if self.stage == Stage::Normal {
                self.stage = Stage::Watch;
                self.distressed = u32::from(distress);
            } else if self.distressed >= ESCALATE_SECONDS {
                self.distressed = 0;
                self.stage = match self.stage {
                    Stage::Watch => Stage::Clients,
                    _ => Stage::Route,
                };
            }
        } else if self.stage != Stage::Normal {
            self.distressed = 0;
            self.calm += 1;
            if self.calm >= CALM_SECONDS {
                self.calm = 0;
                self.stage = match self.stage {
                    Stage::Route => Stage::Clients,
                    Stage::Clients => Stage::Watch,
                    _ => Stage::Normal,
                };
            }
        } else {
            self.learned = self.learned.saturating_add(1);
            let weight = 1.0 / f64::from(self.learned.min(ir.learning_seconds.max(1)));
            self.rate += (rate - self.rate) * weight;
            if let Some(l) = latency {
                if self.latency_ms == 0.0 {
                    self.latency_ms = l;
                } else {
                    self.latency_ms += (l - self.latency_ms) * weight;
                }
            }
        }
        if self.stage < Stage::Clients {
            self.clients = Vec::new();
        } else {
            self.clients.clear();
            self.clients.resize(SLOTS, 0);
        }
        self.requests = 0;
        self.admitted = 0;
        self.responses = 0;
        self.failures = 0;
        self.latency = Duration::ZERO;
        self.notes = 0;
    }

    fn advance(&mut self, now: u64, ir: &AdaptiveIr) {
        if self.second == 0 {
            self.second = now;
        }
        if now > self.second + MAX_GAP {
            let learned = self.learned;
            self.close(ir);
            *self = Route {
                second: now,
                rate: self.rate,
                latency_ms: self.latency_ms,
                learned,
                ..Route::default()
            };
        }
        while self.second < now {
            self.close(ir);
            self.second += 1;
        }
    }
}

impl Protection {
    /// Empty state.
    pub fn new(ir: AdaptiveIr) -> Self {
        Protection {
            ir,
            base: Instant::now(),
            hash: [RandomState::new(), RandomState::new()],
            routes: Mutex::new(HashMap::new()),
        }
    }

    fn route(&self, name: &str) -> Arc<Mutex<Route>> {
        let mut all = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = all.get(name) {
            return Arc::clone(r);
        }
        let name = if all.len() < MAX_ROUTES { name } else { "" };
        Arc::clone(all.entry(name.to_owned()).or_default())
    }

    fn now(&self) -> u64 {
        self.base.elapsed().as_secs() + 1
    }

    /// The stage of a route.
    pub fn stage(&self, route: &str) -> Stage {
        let route = self.route(route);
        let r = route.lock().unwrap_or_else(PoisonError::into_inner);
        r.stage
    }

    /// Counts one more request of the client in this second.
    fn client(&self, r: &mut Route, client: Option<IpAddr>) -> u32 {
        if r.clients.is_empty() {
            return 0;
        }
        let key = match client.map(|ip| ip.to_canonical()) {
            Some(IpAddr::V6(ip)) => IpAddr::V6((ip.to_bits() >> 64 << 64).into()),
            Some(ip) => ip,
            None => return 0,
        };
        let mut least = u32::MAX;
        for h in &self.hash {
            #[allow(clippy::cast_possible_truncation)]
            let slot = h.hash_one(key) as usize % SLOTS;
            r.clients[slot] = r.clients[slot].saturating_add(1);
            least = least.min(r.clients[slot]);
        }
        least
    }

    /// Judges a request in second `now` (seconds since any fixed point, from 1).
    pub fn request(&self, route: &str, client: Option<IpAddr>, now: u64) -> Outcome {
        let route = self.route(route);
        let mut r = route.lock().unwrap_or_else(PoisonError::into_inner);
        r.advance(now, &self.ir);
        r.requests = r.requests.saturating_add(1);
        let over = match r.stage {
            Stage::Normal => None,
            Stage::Watch => (r.requests == 1).then_some(Stage::Watch),
            stage => {
                let share = (r.rate * CLIENT_SHARE).max(f64::from(CLIENT_MIN));
                let budget = (r.rate * f64::from(self.ir.rate_percent) / 100.0)
                    .max(f64::from(self.ir.min_requests_per_second));
                if f64::from(self.client(&mut r, client)) > share {
                    Some(Stage::Clients)
                } else if stage == Stage::Route && f64::from(r.admitted) >= budget {
                    Some(Stage::Route)
                } else {
                    None
                }
            }
        };
        match over {
            Some(stage) if self.ir.enforce && stage > Stage::Watch => Outcome::Shed(stage),
            other => {
                r.admitted = r.admitted.saturating_add(1);
                match other {
                    Some(stage) if r.notes < NOTES_PER_SECOND => {
                        r.notes += 1;
                        Outcome::Note(stage)
                    }
                    _ => Outcome::Pass,
                }
            }
        }
    }

    /// A request that was let through did not go to the backend.
    pub fn refused(&self, route: &str, now: u64) {
        let route = self.route(route);
        let mut r = route.lock().unwrap_or_else(PoisonError::into_inner);
        r.advance(now, &self.ir);
        r.admitted = r.admitted.saturating_sub(1);
    }

    /// Takes a response into account.
    pub fn response(&self, route: &str, status: u16, latency: Duration, now: u64) {
        let route = self.route(route);
        let mut r = route.lock().unwrap_or_else(PoisonError::into_inner);
        r.advance(now, &self.ir);
        r.responses = r.responses.saturating_add(1);
        r.failures = r.failures.saturating_add(u32::from(status >= 500));
        r.latency = r.latency.saturating_add(latency);
    }
}

struct Compiled(Arc<Protection>);

impl RequestGuard for AdaptiveProtection {
    fn id(&self) -> &'static str {
        ids::ADAPTIVE
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        let invalid = |m: String| {
            CompileError::from_diagnostic(Diagnostic::error(
                codes::POLICY_INVALID,
                format!("adaptive protection: {m}"),
            ))
        };
        let state = STATES.get(cx.object.digest, || {
            let ir: AdaptiveIr =
                serde_json::from_value(cx.config().clone()).map_err(|e| invalid(e.to_string()))?;
            if ir.rate_percent <= 100 || ir.latency_percent <= 100 {
                return Err(invalid(
                    "ratePercent and latencyPercent must be over 100".into(),
                ));
            }
            Ok(Protection::new(ir))
        })?;
        Ok(Box::new(Compiled(state)))
    }
}

fn hit(stage: Stage) -> GuardHit {
    let name = match stage {
        Stage::Normal | Stage::Watch => "rate",
        Stage::Clients => "client",
        Stage::Route => "route",
    };
    GuardHit {
        rule: format!("adaptive-protection.{name}"),
        family: "adaptive-protection",
        score: 0,
        tag: None,
    }
}

impl CompiledGuard for Compiled {
    fn check(&self, head: &HeadFacts<'_>) -> GuardDecision {
        let p = &self.0;
        match p.request(head.route, head.tx.client_ip, p.now()) {
            Outcome::Pass => GuardDecision::Pass,
            Outcome::Note(stage) => GuardDecision::Note(vec![hit(stage)]),
            Outcome::Shed(stage) => GuardDecision::Deny {
                hit: hit(stage),
                reason: Reason::AdaptiveProtection,
                code: if stage == Stage::Route {
                    "adaptiveProtection.route"
                } else {
                    "adaptiveProtection.client"
                },
                retry_after: Some(Duration::from_secs(u64::from(
                    p.ir.retry_after_seconds.max(1),
                ))),
            },
        }
    }

    fn wants_outcome(&self) -> bool {
        true
    }

    fn on_outcome(&self, route: &str, status: u16, latency: Duration) {
        self.0.response(route, status, latency, self.0.now());
    }

    fn on_refused(&self, route: &str) {
        self.0.refused(route, self.0.now());
    }
}
