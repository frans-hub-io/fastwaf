//! Step 3: request guards, identity keys and rate limits, local ones and ones that wait for a
//! network backend through [`Step::Pending`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use fastwaf_core::{
    FieldValues, Finding, FindingKind, GuardDecision, GuardHit, HeadFacts, HeaderList, LimitCheck,
    LimitKey, LimitOutcome, Location, Pending, PendingOutcome, RateLimitKey, Reason, RequestHead,
    Step, TxView,
};

use super::{NamePace, RateLimitHit, Transaction};
use crate::normalize::PathIssues;
use crate::policy::CompiledPolicy;
use crate::schema::PointerWriter;

/// Where step 3 stands.
#[derive(Default)]
pub(super) struct LimitState {
    /// Limits answered so far, in check order.
    answered: usize,
    /// The operation's own limit was answered.
    operation_answered: bool,
    waiting: Option<Box<Waiting>>,
    /// `Retry-After` of a guard's refusal.
    retry_after: Option<Duration>,
}

impl LimitState {
    pub(super) fn guard_retry_after(&self, reason: Reason) -> Option<Duration> {
        self.retry_after.filter(|_| {
            matches!(
                reason,
                Reason::AdaptiveProtection
                    | Reason::IpReputation
                    | Reason::Geo
                    | Reason::TlsFingerprint
                    | Reason::LoginProtection
                    | Reason::AccessDenied
                    | Reason::RateLimited
            )
        })
    }
}

/// A rate limit whose backend was asked, and the head to go on with.
struct Waiting {
    index: usize,
    key: LimitKey,
    identity: Option<&'static str>,
    method: Vec<u8>,
    path_and_query: Vec<u8>,
    authority: Vec<u8>,
    scheme: Vec<u8>,
    headers: HeaderList,
    client_ip: Option<std::net::IpAddr>,
    end_of_stream: bool,
}

/// What a rate limit did to the request.
pub(super) enum LimitFlow {
    Pass,
    Decided,
    Pending(Pending),
}

/// Outer bound for the scan of the files of a request; the scanner has its own, shorter one.
const MAX_FILE_WAIT: std::time::Duration = std::time::Duration::from_secs(65);

impl Transaction {
    /// How other servers may read the path.
    pub(super) fn other_paths(&self) -> Vec<String> {
        let path = self.path.as_ref();
        path.map(crate::normalize::other_paths).unwrap_or_default()
    }

    /// Calls `f` with the head as guards, limit keys and decoders see it.
    pub(super) fn with_facts<T>(
        &self,
        head: &RequestHead<'_>,
        f: impl FnOnce(&HeadFacts<'_>) -> T,
    ) -> T {
        let query: Vec<(&[u8], &[u8])> = self
            .query
            .iter()
            .map(|a| (&a.name[..], &a.value[..]))
            .collect();
        let others = self.other_paths();
        f(&HeadFacts {
            tx: TxView {
                request_id: &self.meta.request_id,
                method: head.method,
                path: self
                    .path
                    .as_ref()
                    .map_or(&b"/"[..], |p| p.canonical.as_bytes()),
                other_paths: &others,
                body_bytes: 0,
                path_resolved: self.path_resolved(),
                authority: head.authority,
                headers: head.headers,
                client_ip: head.client_ip,
                client_geo: self.client_geo,
                client_ja4: self.client_ja4,
                challenge_keys: self.challenge_keys.as_deref(),
                caller: self.caller.as_ref(),
                file_scanner: self.file_scanner.as_ref(),
                operation_id: self.operation_id(),
            },
            query: &query,
            route: self.route_key.as_deref().unwrap_or(""),
        })
    }

    /// Request guards. Returns true when one refused the request.
    pub(super) fn step3_guards(&mut self, policy: &CompiledPolicy, head: &RequestHead<'_>) -> bool {
        if policy.guards.is_empty() {
            return false;
        }
        let skip = self.skip_inspection;
        let mut decisions: Vec<GuardDecision> = Vec::with_capacity(policy.guards.len());
        let mut admitted = Vec::new();
        let mut visits = Vec::new();
        self.with_facts(head, |facts| {
            for (i, g) in policy.guards.iter().enumerate() {
                if skip && g.honours_allow() {
                    continue;
                }
                let (d, visit) = g.visit(facts);
                visits.extend(visit);
                let stop = matches!(
                    d,
                    GuardDecision::Deny { .. }
                        | GuardDecision::Challenge { .. }
                        | GuardDecision::Fail { .. }
                );
                if !stop && g.wants_outcome() {
                    admitted.push(i);
                }
                decisions.push(d);
                if stop {
                    break;
                }
            }
        });
        self.admitted_by = admitted;
        self.shape = visits
            .iter()
            .any(|v| v.wants_shape())
            .then(fastwaf_core::shape::ShapeBuilder::default);
        self.keep_files = visits.iter().any(|v| v.wants_files());
        self.keep_field = visits.iter().any(|v| !v.wants_fields().is_empty());
        self.feed_raw = visits.iter().any(|v| v.wants_raw());
        self.visits = visits;
        self.take_guard_decisions(policy, decisions)
    }

    pub(super) fn path_resolved(&self) -> bool {
        self.path
            .as_ref()
            .is_none_or(|p| !p.issues.intersects(PathIssues::UNRESOLVED))
    }

    /// Passes the shape and the wanted field of the body to the visits.
    pub(super) fn guard_body(&mut self, policy: &CompiledPolicy) {
        if self.hard.is_some() || self.failure.is_some() {
            return;
        }
        if let Some(shape) = self.shape.take().and_then(|b| b.finish()) {
            for v in self.visits.iter_mut().filter(|v| v.wants_shape()) {
                v.on_shape(&shape);
            }
        }
        self.guard_field(policy);
        if self.hard.is_some() || self.failure.is_some() {
            return;
        }
        if !self.visits.iter().any(|v| v.wants_body()) {
            return;
        }
        let mut visits = std::mem::take(&mut self.visits);
        let mut pointers = String::new();
        let mut writer = PointerWriter::default();
        let mut pace = NamePace::default();
        let free: Vec<_> = self
            .body_free
            .iter()
            .map_while(|f| {
                if !pace.goes_on(pointers.len(), &self.budget) {
                    return None;
                }
                let start = pointers.len();
                writer.push(f, &mut pointers);
                Some((start..pointers.len(), f.value()))
            })
            .collect();
        if self.budget.is_over() {
            self.visits = visits;
            self.out_of_time();
            return;
        }
        let fields: Vec<(&[u8], &[u8])> = free
            .iter()
            .map(|(at, v)| (&pointers.as_bytes()[at.clone()], v.as_bytes()))
            .chain(
                self.body_text
                    .iter()
                    .map(|(n, v)| (n.as_bytes(), v.as_slice())),
            )
            .collect();
        let decisions = visits
            .iter_mut()
            .filter(|v| v.wants_body())
            .map(|v| v.on_body(&fields))
            .collect();
        self.visits = visits;
        self.take_guard_decisions(policy, decisions);
    }

    /// Tells the visits that no more of the body comes, once, and passes the wanted fields of
    /// the request to them.
    pub(super) fn guard_field(&mut self, policy: &CompiledPolicy) {
        if self.hard.is_some() || self.failure.is_some() {
            return;
        }
        if std::mem::take(&mut self.feed_raw) {
            let whole = self.whole_body();
            let raw = self.visits.iter_mut().filter(|v| v.wants_raw());
            let decisions = raw.map(|v| v.on_raw_end(whole)).collect();
            self.take_guard_decisions(policy, decisions);
        }
        if !std::mem::take(&mut self.keep_field) || self.hard.is_some() || self.failure.is_some() {
            return;
        }
        let mut visits = std::mem::take(&mut self.visits);
        let mut decisions = Vec::new();
        for v in &mut visits {
            let wanted = v.wants_fields();
            if !wanted.is_empty() {
                let fields: Vec<_> = wanted.iter().map(|f| self.field_values(f)).collect();
                decisions.push(v.on_fields(&fields));
            }
        }
        self.visits = visits;
        self.take_guard_decisions(policy, decisions);
    }

    /// All of the body came through here.
    fn whole_body(&self) -> bool {
        !self.uninspected_body && !self.oversize_allowed && !self.message_stream
    }

    /// The values of one field of the request, as any backend could read them, and whether all
    /// of the body could be read.
    fn field_values(&self, field: &str) -> FieldValues {
        let names = crate::field::Names::new(field);
        let mut out = crate::field::Values::default();
        for a in self.query.iter().filter(|a| names.has(&a.name)) {
            out.add(&String::from_utf8_lossy(&a.value));
        }
        for (_, v) in self
            .part_values
            .iter()
            .flatten()
            .filter(|(n, _)| names.has(n.as_bytes()))
        {
            out.add(v);
        }
        let read = match self.raw_body.as_deref() {
            Some(raw) if !raw.is_empty() => names.values(raw, &mut out),
            _ => true,
        };
        FieldValues {
            complete: read && self.whole_body() && !out.more,
            values: out.all,
        }
    }

    /// Hands the uploaded files to the visit that wants them.
    pub(super) fn guard_files(&mut self) -> Option<Pending> {
        let mut files = std::mem::take(&mut self.files);
        if self.raw_is_file
            && let Some(raw) = self.raw_body.take()
            && !raw.is_empty()
            && !self.is_data(&raw)
        {
            files.push(raw.into());
        }
        if files.is_empty() || self.hard.is_some() || self.failure.is_some() {
            return None;
        }
        let work = self
            .visits
            .iter_mut()
            .find(|v| v.wants_files())?
            .on_files(files)?;
        self.scanning = true;
        Some(Pending {
            work: Box::pin(async move { PendingOutcome::Guard(work.await) }),
            deadline: Instant::now() + MAX_FILE_WAIT,
            extends: true,
        })
    }

    /// Goes on after the files were scanned.
    pub(super) fn resume_files(&mut self, outcome: PendingOutcome) -> Step {
        self.enter();
        let decision = match outcome {
            PendingOutcome::Guard(d) => d,
            _ => GuardDecision::Fail {
                code: "fileScan.unavailable",
            },
        };
        if let Some(policy) = self.policy.clone() {
            self.take_guard_decisions(&policy, vec![decision]);
        }
        let step = self.done();
        self.leave();
        step
    }

    fn take_guard_decisions(
        &mut self,
        policy: &CompiledPolicy,
        decisions: Vec<GuardDecision>,
    ) -> bool {
        for d in decisions {
            match d {
                GuardDecision::Pass => {}
                GuardDecision::Note(hits) => hits.into_iter().for_each(|h| self.guard_hit(h)),
                GuardDecision::Fail { code } => {
                    self.set_failure(Reason::InternalError, code);
                    return true;
                }
                GuardDecision::Challenge {
                    hit,
                    reason,
                    code,
                    page,
                } => {
                    self.guard_hit(hit);
                    self.challenge = Some(page);
                    self.set_hard(reason, 403, code);
                    return true;
                }
                GuardDecision::Deny {
                    hit,
                    reason,
                    code,
                    retry_after,
                } => {
                    self.guard_hit(hit);
                    self.limits.retry_after = retry_after;
                    let status = if retry_after.is_some() {
                        429
                    } else if reason == Reason::Unauthenticated {
                        401
                    } else {
                        policy.ir.block_response.status
                    };
                    self.set_hard(reason, status, code);
                    return true;
                }
            }
        }
        false
    }

    /// Tells the guards that learn from outcomes that the request does not reach the backend.
    pub(super) fn release_guards(&mut self) {
        for mut v in self.visits.drain(..) {
            v.on_refused();
        }
        let admitted = std::mem::take(&mut self.admitted_by);
        let Some(policy) = self.policy.as_ref() else {
            return;
        };
        let route = self.route_key.as_deref().unwrap_or("");
        for g in admitted.iter().filter_map(|i| policy.guards.get(*i)) {
            g.on_refused(route);
        }
    }

    fn guard_hit(&mut self, hit: GuardHit) {
        let mut f = Finding::new(FindingKind::Detector, Location::ClientIp, hit.score);
        f.rule = Some(hit.rule);
        f.family = Some(hit.family.to_owned());
        self.findings.push(f);
        if let Some(tag) = hit.tag
            && !self.tags.contains(&tag)
        {
            self.tags.push(tag);
        }
    }

    /// Step 3 (after protocol checks, header limits and guards): the policy's rate limits. Limits
    /// keyed by the client (`clientIPAndRoute`, `clientIP`) are checked before `route` limits,
    /// each group in policy order; the first that refuses the request decides it
    /// (`rate_limited`, 429), and the limits after it do not count the request, so a client over
    /// its own limit does not use up a route's shared budget. Requests without a client address
    /// share one unknown-client key in each client-keyed limit. Limits an operation names
    /// (`x-fastwaf-rate-limit`) are not checked here but after route matching
    /// ([`Self::operation_rate_limit`]).
    pub(super) fn step3_rate_limits(
        &mut self,
        policy: &Arc<CompiledPolicy>,
        head: &RequestHead<'_>,
    ) -> LimitFlow {
        if policy.limiters.is_empty() {
            return LimitFlow::Pass;
        }
        let limits = || {
            policy
                .ir
                .rate_limits
                .iter()
                .enumerate()
                .filter(|(i, _)| !policy.op_scoped.get(*i).copied().unwrap_or(false))
        };
        let client_first = limits()
            .filter(|(_, r)| r.key != RateLimitKey::Route)
            .chain(limits().filter(|(_, r)| r.key == RateLimitKey::Route));
        for (index, _) in client_first.skip(self.limits.answered) {
            let (key, identity) = self.limit_key(policy, index, head);
            self.limits.answered += 1;
            match self.check_limit(policy, index, key, identity, head) {
                LimitFlow::Pass => {}
                other => return other,
            }
        }
        LimitFlow::Pass
    }

    /// The operation's own rate limit (`x-fastwaf-rate-limit`), after route matching: the
    /// named limit counted for this operation only.
    pub(super) fn operation_rate_limit(
        &mut self,
        policy: &Arc<CompiledPolicy>,
        head: &RequestHead<'_>,
        operation: usize,
    ) -> LimitFlow {
        if self.limits.operation_answered {
            return LimitFlow::Pass;
        }
        let Some(index) = policy.op_limits.get(operation).copied().flatten() else {
            return LimitFlow::Pass;
        };
        if policy.ir.rate_limits.get(index).is_none() {
            return LimitFlow::Pass;
        }
        self.limits.operation_answered = true;
        let (key, identity) = self.limit_key(policy, index, head);
        let key = LimitKey::for_operation(operation as u32, &key);
        self.check_limit(policy, index, key, identity, head)
    }

    /// The key of limit `index`: a verified identity when the limit has one, else its own key.
    fn limit_key(
        &self,
        policy: &CompiledPolicy,
        index: usize,
        head: &RequestHead<'_>,
    ) -> (LimitKey, Option<&'static str>) {
        let rule = &policy.ir.rate_limits[index];
        if !policy.limit_keyers.is_empty()
            && let Some(key) = self.with_facts(head, |facts| {
                policy
                    .limit_keyers
                    .iter()
                    .find_map(|k| k.key(&rule.name, facts))
            })
        {
            let kind = key.identity_kind();
            return (key, kind);
        }
        let route = self.route_key.as_deref().unwrap_or("");
        let key = match (rule.key, head.client_ip) {
            (RateLimitKey::Route, _) => LimitKey::route(route),
            (RateLimitKey::ClientIp, Some(ip)) => LimitKey::client_ip(ip),
            (RateLimitKey::ClientIpAndRoute, Some(ip)) => LimitKey::client_ip_and_route(ip, route),
            (RateLimitKey::ClientIp, None) => {
                crate::ratelimit::note_no_client();
                LimitKey::unknown_client()
            }
            (RateLimitKey::ClientIpAndRoute, None) => {
                crate::ratelimit::note_no_client();
                LimitKey::unknown_client_and_route(route)
            }
        };
        (key, None)
    }

    /// Counts the request in limit `index` under `key`.
    fn check_limit(
        &mut self,
        policy: &Arc<CompiledPolicy>,
        index: usize,
        key: LimitKey,
        identity: Option<&'static str>,
        head: &RequestHead<'_>,
    ) -> LimitFlow {
        let Some(limiter) = policy.limiters.get(index) else {
            return LimitFlow::Pass;
        };
        let ready = match limiter.check(&key) {
            LimitCheck::Ready(o) => Some(o),
            LimitCheck::Pending(_) => None,
        };
        if let Some(outcome) = ready {
            return if self.limit_outcome(index, outcome, identity) {
                LimitFlow::Decided
            } else {
                LimitFlow::Pass
            };
        }
        let deadline = Instant::now() + limiter.timeout();
        let (policy, asked) = (Arc::clone(policy), key.clone());
        self.limits.waiting = Some(Box::new(Waiting {
            index,
            key,
            identity,
            method: head.method.to_vec(),
            path_and_query: head.path_and_query.to_vec(),
            authority: head.authority.to_vec(),
            scheme: head.scheme.to_vec(),
            headers: head.headers.clone(),
            client_ip: head.client_ip,
            end_of_stream: head.end_of_stream,
        }));
        LimitFlow::Pending(Pending {
            work: Box::pin(async move {
                let Some(limiter) = policy.limiters.get(index) else {
                    return PendingOutcome::DeadlineExceeded;
                };
                PendingOutcome::Limit(match limiter.check(&asked) {
                    LimitCheck::Ready(o) => o,
                    LimitCheck::Pending(f) => f.await,
                })
            }),
            deadline,
            extends: false,
        })
    }

    /// True when the limit refused the request (`rate_limited`, 429) or its backend failed.
    fn limit_outcome(
        &mut self,
        index: usize,
        outcome: LimitOutcome,
        identity: Option<&'static str>,
    ) -> bool {
        match outcome {
            LimitOutcome::Allowed => false,
            LimitOutcome::Limited {
                retry_after,
                observed,
            } => {
                self.rate_limit = Some(RateLimitHit {
                    index,
                    retry_after,
                    observed,
                    identity,
                });
                self.set_hard(Reason::RateLimited, 429, "rateLimit.exceeded");
                true
            }
            LimitOutcome::BackendError => {
                self.set_failure(Reason::InternalError, "rateLimit.backend");
                true
            }
        }
    }

    /// Goes on with the head after a pending limit.
    pub(super) fn resume_limit(&mut self, outcome: PendingOutcome) -> Step {
        let Some(w) = self.limits.waiting.take() else {
            return Step::Continue;
        };
        let Some(policy) = self.policy.clone() else {
            return Step::Continue;
        };
        self.enter();
        let outcome = match outcome {
            PendingOutcome::Limit(o) => o,
            _ => policy
                .limiters
                .get(w.index)
                .map_or(LimitOutcome::BackendError, |l| l.fallback(&w.key)),
        };
        let step = if self.limit_outcome(w.index, outcome, w.identity) {
            self.done()
        } else {
            self.limits_and_route(
                &policy,
                &RequestHead {
                    method: &w.method,
                    path_and_query: &w.path_and_query,
                    authority: &w.authority,
                    scheme: &w.scheme,
                    headers: &w.headers,
                    client_ip: w.client_ip,
                    gateway_request_id: None,
                    trace_parent: None,
                    end_of_stream: w.end_of_stream,
                },
            )
        };
        self.leave();
        step
    }
}
