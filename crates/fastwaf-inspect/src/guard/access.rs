//! What a caller may reach (`access-control`): conditions on the claims of a verified token, and
//! a limit on how many different objects one caller asks for.
//!
//! A rule restricts, so it applies to every way a server may read the path, and a value that
//! occurs several times must satisfy it each time. Objects are counted per pod and in memory,
//! in one table of all policies of bounded size; only hashes are kept.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use fastwaf_core::{
    Caller, CompileError, CompiledGuard, Feature, FieldValues, GuardDecision, GuardHit, GuardVisit,
    HeadFacts, LimitKey, PluginContext, Reason, RequestGuard, ResponseHead, TxView,
};
use fastwaf_ir::plugins::{
    AccessControlIr, AccessRuleIr, ClaimConditionIr, ClaimTestIr, EnumerationIr,
    ReputationActionIr, ids,
};

use crate::guard::{Acting, invalid_rule, join, react, valid_tag};
use crate::token::single;

/// The `access-control` plugin.
pub struct AccessControl;

/// Headers with which some servers let a client replace the method.
const METHOD_HEADERS: [&[u8]; 3] = [
    b"x-http-method-override",
    b"x-http-method",
    b"x-method-override",
];

enum Segment {
    Literal(String),
    Param(String),
}

/// A path template.
struct Template {
    segments: Vec<Segment>,
    /// Also everything below.
    below: bool,
}

impl Template {
    fn parse(text: &str) -> Result<Self, String> {
        let bad = || format!("{text}: not a path template");
        let (path, below) = match text.strip_suffix("/*") {
            Some(p) => (p, true),
            None => (text, false),
        };
        let mut segments = Vec::new();
        if !path.is_empty() || !below {
            let path = path.strip_prefix('/').ok_or_else(bad)?;
            for s in path.strip_suffix('/').unwrap_or(path).split('/') {
                let param = s.strip_prefix('{').and_then(|s| s.strip_suffix('}'));
                segments.push(match param {
                    Some(p) if !p.is_empty() => Segment::Param(p.to_owned()),
                    _ if s.contains(['{', '}', '*']) => return Err(bad()),
                    _ => Segment::Literal(s.to_owned()),
                });
            }
        }
        let mut names = HashSet::new();
        for s in &segments {
            if let Segment::Param(p) = s
                && !names.insert(p.as_str())
            {
                return Err(format!("{text}: {p} is there twice"));
            }
        }
        Ok(Template { segments, below })
    }

    fn has(&self, param: &str) -> bool {
        self.segments
            .iter()
            .any(|s| matches!(s, Segment::Param(p) if p == param))
    }

    /// The segments that stand for parameters, when the template matches `path`.
    fn matches<'a>(&self, path: &'a [u8]) -> Option<Vec<&'a [u8]>> {
        let path = path.strip_prefix(b"/")?;
        let path = path.strip_suffix(b"/").unwrap_or(path);
        let mut parts = path.split(|b| *b == b'/');
        let mut params = Vec::new();
        for s in &self.segments {
            let part = parts.next()?;
            match s {
                Segment::Literal(l) if l.as_bytes().eq_ignore_ascii_case(part) => {}
                Segment::Param(_) if !part.is_empty() => params.push(part),
                _ => return None,
            }
        }
        (self.below || parts.next().is_none()).then_some(params)
    }

    /// Every reading of the path of `tx` that the template matches.
    fn readings<'a>(&self, tx: &TxView<'a>) -> Vec<Vec<&'a [u8]>> {
        std::iter::once(tx.path)
            .chain(tx.other_paths.iter().map(String::as_bytes))
            .filter_map(|p| self.matches(p))
            .collect()
    }

    fn position(&self, param: &str) -> Option<usize> {
        self.segments
            .iter()
            .filter_map(|s| match s {
                Segment::Param(p) => Some(p),
                Segment::Literal(_) => None,
            })
            .position(|p| p == param)
    }
}

struct Rule {
    id: String,
    path: Template,
    ir: AccessRuleIr,
}

struct Enumeration {
    paths: Vec<Template>,
    ir: EnumerationIr,
}

struct Compiled {
    rules: Vec<Rule>,
    enumeration: Option<Arc<Enumeration>>,
}

impl Acting for Enumeration {
    fn id(&self) -> &str {
        "access-control.enumeration"
    }

    fn action(&self) -> &ReputationActionIr {
        &self.ir.action
    }
}

impl RequestGuard for AccessControl {
    fn id(&self) -> &'static str {
        ids::ACCESS_CONTROL
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        let bad = |m: String| invalid_rule(ids::ACCESS_CONTROL, m);
        let ir: AccessControlIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| bad(e.to_string()))?;
        if !ir.rules.is_empty() && cx.object(ids::CALLER).is_none() {
            return Err(bad("rules need callerIdentity".into()));
        }
        let mut rules = Vec::with_capacity(ir.rules.len());
        for mut r in ir.rules {
            let path = Template::parse(&r.path).map_err(|m| bad(format!("{}: {m}", r.name)))?;
            if r.require.is_empty() {
                return Err(bad(format!("{}: requires nothing", r.name)));
            }
            for c in r.require.iter_mut().chain(&mut r.unless) {
                match &mut c.is {
                    ClaimTestIr::Path(p) if !path.has(p) => {
                        return Err(bad(format!("{}: the path has no {{{p}}}", r.name)));
                    }
                    ClaimTestIr::Header { name, .. } => name.make_ascii_lowercase(),
                    _ => {}
                }
            }
            if r.unless
                .iter()
                .any(|c| !matches!(c.is, ClaimTestIr::AnyOf(_)))
            {
                return Err(bad(format!("{}: unless compares with values", r.name)));
            }
            rules.push(Rule {
                id: format!("{}.{}", ids::ACCESS_CONTROL, r.name),
                path,
                ir: r,
            });
        }
        // A rule that refuses decides before one that only records.
        rules.sort_by_key(|r| !r.ir.block);
        let enumeration = match ir.enumeration {
            None => None,
            Some(e) => {
                let paths = e
                    .paths
                    .iter()
                    .map(|p| Template::parse(p))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|m| bad(format!("enumeration: {m}")))?;
                let counts =
                    |t: &Template| t.segments.iter().any(|s| matches!(s, Segment::Param(_)));
                if paths.is_empty() || !paths.iter().all(counts) {
                    return Err(bad("enumeration: every path needs a {parameter}".into()));
                }
                if e.objects == 0 || e.objects > MAX_OBJECTS || e.period_ms == 0 {
                    return Err(bad(format!(
                        "enumeration: needs a period and 1 to {MAX_OBJECTS} objects"
                    )));
                }
                if matches!(&e.action, ReputationActionIr::Tag(t) if !valid_tag(t)) {
                    return Err(bad("enumeration: not a valid tag".into()));
                }
                Some(Arc::new(Enumeration { paths, ir: e }))
            }
        };
        Ok(Box::new(Compiled { rules, enumeration }))
    }
}

/// The values of a claim; the scopes of a token are one text with spaces.
pub(crate) fn claim_values(caller: &Caller, claim: &str) -> Vec<String> {
    let texts = caller.texts(claim);
    if matches!(claim, "scope" | "scp") {
        texts
            .iter()
            .flat_map(|t| t.split_ascii_whitespace().map(str::to_owned))
            .collect()
    } else {
        texts
    }
}

pub(crate) fn any_of(caller: &Caller, c: &ClaimConditionIr) -> bool {
    matches!(&c.is, ClaimTestIr::AnyOf(all)
        if claim_values(caller, &c.claim).iter().any(|v| all.contains(v)))
}

/// A condition on a field that is known once the body is.
struct Open {
    field: String,
    optional: bool,
    allowed: Vec<String>,
    rule: String,
    block: bool,
}

fn denied(rule: &str, block: bool, signed_in: bool) -> GuardDecision {
    let hit = GuardHit {
        rule: rule.to_owned(),
        family: ids::ACCESS_CONTROL,
        score: 0,
        tag: None,
    };
    if !block {
        return GuardDecision::Note(vec![hit]);
    }
    let (reason, code) = if signed_in {
        (Reason::AccessDenied, "accessControl.denied")
    } else {
        (Reason::Unauthenticated, "accessControl.token")
    };
    GuardDecision::Deny {
        hit,
        reason,
        code,
        retry_after: None,
    }
}

impl Rule {
    fn covers(&self, tx: &TxView<'_>) -> bool {
        let is = |m: &[u8]| {
            if self.ir.methods.is_empty() {
                m != b"OPTIONS"
            } else {
                self.ir.methods.iter().any(|x| x.as_bytes() == m)
            }
        };
        is(tx.method)
            || METHOD_HEADERS
                .iter()
                .flat_map(|h| tx.headers.get_all(h))
                .any(|m| is(&m.trim_ascii().to_ascii_uppercase()))
    }

    /// Checks what the head tells; conditions on fields go to `open`.
    fn check(&self, tx: &TxView<'_>, open: &mut Vec<Open>) -> GuardDecision {
        let readings = self.path.readings(tx);
        if readings.is_empty() || !self.covers(tx) {
            return GuardDecision::Pass;
        }
        let Some(caller @ Caller::Verified(_)) = tx.caller else {
            return denied(&self.id, self.ir.block, false);
        };
        if self.ir.unless.iter().any(|c| any_of(caller, c)) {
            return GuardDecision::Pass;
        }
        let before = open.len();
        for c in &self.ir.require {
            let allowed = || caller.texts(&c.claim);
            let holds = match &c.is {
                ClaimTestIr::AnyOf(_) => any_of(caller, c),
                ClaimTestIr::Path(p) => {
                    let allowed = allowed();
                    self.path.position(p).is_some_and(|i| {
                        readings.iter().all(|r| {
                            allowed
                                .iter()
                                .any(|a| Some(a.as_bytes()) == r.get(i).copied())
                        })
                    })
                }
                ClaimTestIr::Header { name, optional } => {
                    match (tx.headers.first(name.as_bytes()), single(tx.headers, name)) {
                        (None, _) => *optional,
                        (_, Some(v)) => allowed().iter().any(|a| a.as_bytes() == v.trim_ascii()),
                        _ => false,
                    }
                }
                ClaimTestIr::Field { name, optional } => {
                    open.push(Open {
                        field: name.clone(),
                        optional: *optional,
                        allowed: allowed(),
                        rule: self.id.clone(),
                        block: self.ir.block,
                    });
                    true
                }
            };
            if !holds {
                open.truncate(before);
                return denied(&self.id, self.ir.block, true);
            }
        }
        GuardDecision::Pass
    }
}

impl CompiledGuard for Compiled {
    fn honours_allow(&self) -> bool {
        false
    }

    fn visit(&self, head: &HeadFacts<'_>) -> (GuardDecision, Option<Box<dyn GuardVisit>>) {
        let mut decision = self
            .enumeration
            .as_ref()
            .map_or(GuardDecision::Pass, |e| e.check(head, &TABLE));
        let mut open = Vec::new();
        for r in &self.rules {
            if matches!(decision, GuardDecision::Deny { .. }) {
                return (decision, None);
            }
            decision = join(decision, r.check(&head.tx, &mut open));
        }
        let visit = (!open.is_empty() && !matches!(decision, GuardDecision::Deny { .. }))
            .then(|| Box::new(Fields(open)) as Box<dyn GuardVisit>);
        (decision, visit)
    }
}

struct Fields(Vec<Open>);

impl GuardVisit for Fields {
    fn wants_fields(&self) -> Vec<String> {
        self.0.iter().map(|o| o.field.clone()).collect()
    }

    fn on_fields(&mut self, fields: &[FieldValues]) -> GuardDecision {
        let mut decision = GuardDecision::Pass;
        for (o, f) in self.0.iter().zip(fields) {
            let holds = f.complete
                && (o.optional || !f.values.is_empty())
                && f.values.iter().all(|v| o.allowed.contains(v));
            if !holds {
                decision = join(decision, denied(&o.rule, o.block, true));
            }
        }
        decision
    }

    fn wants_response(&self) -> bool {
        false
    }

    fn on_response(&mut self, _head: &ResponseHead<'_>, _documented: Option<bool>) {}

    fn on_refused(&mut self) {}
}

/// Most objects a limit may have.
const MAX_OBJECTS: u32 = 1000;
const SHARDS: usize = 16;
/// Callers and objects one shard remembers.
const CALLERS: usize = 8_000;
const OBJECTS: usize = 128_000;

/// What one caller asked for.
struct Seen {
    /// End of its period, in nanoseconds of the process clock.
    until: u64,
    objects: Vec<u32>,
}

#[derive(Default)]
struct Shard {
    callers: HashMap<u64, Seen>,
    objects: usize,
}

struct Table {
    start: Instant,
    keys: RandomState,
    shards: [Mutex<Shard>; SHARDS],
}

static TABLE: LazyLock<Table> = LazyLock::new(Table::new);

impl Shard {
    /// Makes room: forgets callers whose period is over, else the half that asked for least.
    fn prune(&mut self, now: u64) {
        self.callers.retain(|_, s| s.until > now);
        self.count();
        if self.callers.len() < CALLERS && self.objects < OBJECTS {
            return;
        }
        let mut sizes: Vec<(usize, u64)> = self
            .callers
            .iter()
            .map(|(k, s)| (s.objects.len(), *k))
            .collect();
        let half = sizes.len() / 2;
        sizes.select_nth_unstable(half);
        for (_, k) in &sizes[..=half] {
            self.callers.remove(k);
        }
        self.count();
    }

    fn count(&mut self) {
        self.objects = self.callers.values().map(|s| s.objects.len()).sum();
    }
}

impl Table {
    fn new() -> Self {
        Table {
            start: Instant::now(),
            keys: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::default()),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// Notes that `caller` asked for `object`, or says how long until it may ask for one more.
    /// An object it had before is always allowed.
    fn note(
        &self,
        caller: u64,
        object: u32,
        limit: u32,
        period: Duration,
        now: u64,
    ) -> Result<(), Duration> {
        let mut shard = self.shards[caller as usize % SHARDS]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let shard = &mut *shard;
        if let Some(s) = shard.callers.get_mut(&caller) {
            if s.until > now {
                if s.objects.contains(&object) {
                    return Ok(());
                }
                if s.objects.len() >= limit as usize {
                    return Err(Duration::from_nanos(s.until - now));
                }
                s.objects.push(object);
                shard.objects += 1;
                if shard.objects >= OBJECTS {
                    shard.prune(now);
                }
                return Ok(());
            }
            shard.objects -= s.objects.len();
            shard.callers.remove(&caller);
        }
        if shard.callers.len() >= CALLERS || shard.objects >= OBJECTS {
            shard.prune(now);
        }
        let period = u64::try_from(period.as_nanos()).unwrap_or(u64::MAX);
        shard.callers.insert(
            caller,
            Seen {
                until: now.saturating_add(period),
                objects: vec![object],
            },
        );
        shard.objects += 1;
        Ok(())
    }
}

impl Enumeration {
    fn check(&self, head: &HeadFacts<'_>, table: &Table) -> GuardDecision {
        let tx = &head.tx;
        let mut objects: Vec<_> = self
            .paths
            .iter()
            .enumerate()
            .map(|(i, t)| (i, t.readings(tx)))
            .find(|(_, all)| !all.is_empty())
            .map(|(i, all)| all.into_iter().map(|p| (i, p)).collect())
            .unwrap_or_default();
        objects.dedup();
        if objects.is_empty() {
            return GuardDecision::Pass;
        }
        let subject = tx.caller.and_then(|c| {
            let sub = c.texts("sub").into_iter().next()?;
            Some((c.texts("iss"), sub))
        });
        let address = || tx.client_ip.map(|ip| LimitKey::client_ip(ip).0);
        let caller = match &subject {
            Some(s) => table.keys.hash_one((head.route, s)),
            None => table.keys.hash_one((head.route, address())),
        };
        let period = Duration::from_millis(self.ir.period_ms);
        // Each object that a server may take the path for counts.
        let noted = objects.iter().try_for_each(|o| {
            #[allow(clippy::cast_possible_truncation)]
            let object = table.keys.hash_one(o) as u32;
            table.note(caller, object, self.ir.objects, period, table.now())
        });
        match noted {
            Ok(()) => GuardDecision::Pass,
            Err(wait) => match react(
                std::iter::once(self),
                ids::ACCESS_CONTROL,
                Reason::AccessDenied,
                "accessControl.enumeration",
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_match_whole_segments() {
        let is = |t: &str, p: &str| {
            Template::parse(t).unwrap().matches(p.as_bytes()).map(|v| {
                v.iter()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join(",")
            })
        };
        let some = |s: &str| Some(s.to_owned());
        assert_eq!(is("/users/{id}", "/users/7"), some("7"));
        assert_eq!(is("/users/{id}", "/Users/7/"), some("7"));
        assert_eq!(is("/users/{id}", "/users/7/x"), None);
        assert_eq!(is("/users/{id}", "/users/"), None);
        assert_eq!(is("/users/{id}/*", "/users/7"), some("7"));
        assert_eq!(is("/{a}/x/{b}/*", "/1/x/2/3/4"), some("1,2"));
        assert_eq!(is("/*", "/a/b"), some(""));
        assert_eq!(is("/", "/"), some(""));
        for bad in ["users", "/a{b}", "/{}", "/{a}/{a}", "/a*", "/*/a"] {
            assert!(Template::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_caller_keeps_what_it_had() {
        let t = Table::new();
        let p = Duration::from_nanos(100);
        for o in 0..3 {
            t.note(1, o, 3, p, 10).unwrap();
        }
        assert_eq!(t.note(1, 9, 3, p, 50), Err(Duration::from_nanos(60)));
        t.note(1, 2, 3, p, 50).unwrap();
        t.note(2, 9, 3, p, 50).unwrap();
        t.note(1, 9, 3, p, 110).unwrap();
    }

    #[test]
    fn a_flood_leaves_the_callers_that_asked_for_most() {
        let t = Table::new();
        let p = Duration::from_secs(1);
        for o in 0..90 {
            t.note(0, o, 100, p, 1).unwrap();
        }
        for c in 1..=3 * CALLERS as u64 {
            t.note(c * SHARDS as u64, 1, 100, p, 1).unwrap();
        }
        let shard = t.shards[0].lock().unwrap();
        assert!(shard.callers.len() <= CALLERS);
        assert_eq!(shard.callers.get(&0).map(|s| s.objects.len()), Some(90));
    }
}
