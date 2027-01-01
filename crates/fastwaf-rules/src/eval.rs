//! Evaluation API for pipeline steps 5 (head fields) and 7 (body fields) (contract §4.1, §4.4,
//! FW-R11, FW-R44).
//!
//! The engine borrows its parsed request into a [`RequestFields`] (slices only, nothing is
//! copied), picks a [`RuleSelection`] computed once per policy from the signature settings, and
//! calls [`CompiledRuleSet::evaluate`] with a per-request [`ScanState`] and [`ScanBudget`]:
//!
//! ```
//! use fastwaf_rules::{
//!     CompileLimits, CompiledRuleSet, Pair, RequestFields, RuleFilter, ScanBudget, ScanState,
//!     builtin_detectors, load_rule_set_yaml, LoadLimits, BASE_RULES_YAML,
//! };
//! use fastwaf_core::Findings;
//!
//! let loaded = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default()).unwrap();
//! let compiled = CompiledRuleSet::compile(&loaded.rule_set, &builtin_detectors(),
//!     &CompileLimits::default()).unwrap().rule_set;
//! let selection = compiled.select(&RuleFilter::paranoia(1, 1));
//!
//! let query = [Pair::new(b"id", b"1' OR '1'='1")];
//! let fields = RequestFields { query: &query, ..RequestFields::default() };
//! let mut state = ScanState::new();
//! let mut budget = ScanBudget::from_cpu_budget_ms(50);
//! let mut findings = Findings::new();
//! compiled.evaluate(&selection, &fields, &mut state, &mut budget, &mut findings).unwrap();
//! assert!(findings.iter().any(|f| f.family.as_deref() == Some("sqli")));
//! ```
//!
//! Evaluation order is deterministic: targets in [`TargetKind::ALL`] order, fields in slice
//! order, groups by transform chain, rules in rule set order. A rule fires at most once per
//! [`ScanState`] (its first matching field), so the findings of one request are bounded by the
//! number of rules. A match that [`FieldExclusions`] suppress in its field does not count as
//! firing: it is reported once per rule with `excluded_by`, and the rule still looks at the
//! other fields. Each (field, transform chain) pair is transformed once per call, and chains
//! share their common steps (a transform already seen to leave a value unchanged, or already
//! applied to it, is not run again, but still charged as reading it). Every transform read,
//! scan and regex call is charged to the budget; work that provably cannot change the result
//! is skipped and not charged (a group whose rules cannot match a value that short, a regex
//! whose byte clauses the value does not meet). A field whose value repeats an earlier field
//! of the same kind, while no rule fired in between, replays the recorded charges of that
//! earlier evaluation and runs only its `detect` rules again (`Memo`).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use fastwaf_core::{
    FieldRef, Finding, FindingKind, Findings, InspectError, Location, MatchMeta, Reason,
};
use fastwaf_ir::{Family, SignatureIr};
use fastwaf_libinjection::{detect_sqli_span_until, detect_xss_reason_until};
use regex_automata::{PatternSet, meta};

use crate::backtrack::BacktrackOutcome;
use crate::bounded::{BoundedRegex, DIRECT_STEPS};
use crate::compile::{
    AllOfMatcher, CompiledRuleSet, GroupMatcher, MergedPrefilter, Op, PartMatcher,
};
use crate::prefilter::ByteClass;
use crate::target::TargetKind;
use crate::timed;
use crate::transform::ChainMemo;

/// Maximum bytes of a field path copied into a finding.
pub const MAX_FIELD_PATH_BYTES: usize = 256;

/// A borrowed name/value pair (query parameter, header, cookie, body field).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pair<'a> {
    /// Name: the parameter / header (lowercase) / cookie name, or a JSON pointer for body fields.
    pub name: &'a [u8],
    /// Value bytes as decoded by the engine (query decoded once, §4.6).
    pub value: &'a [u8],
}

impl<'a> Pair<'a> {
    /// A pair.
    pub const fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        Pair { name, value }
    }
}

/// The request's fields by target, borrowed from the engine's parsed request. Fields not
/// available at the current step stay `None` / empty: step 5 fills the head fields, step 7 the
/// body fields.
///
/// | Target | Field | Inspected bytes | Field path in findings |
/// |---|---|---|---|
/// | `method` | `method` | the method | none |
/// | `path.raw` | `path_raw` | raw path without query | none |
/// | `path.normalized` | `path_normalized` | normalized path | none |
/// | `path.segments` | `path_segments` | each segment | segment index |
/// | `query.names` / `query.values` | `query` | `name` / `value` | `name` |
/// | `headers.names` / `headers.values[:h]` | `headers` | `name` / `value` | `name` |
/// | `cookies.names` / `cookies.values` | `cookies` | `name` / `value` | `name` |
/// | `body.raw` | `body_raw` | whole body | none |
/// | `body.names` | `body_names` | `value` (the member name) | `name` (its JSON pointer) |
/// | `body.freeText` | `body_free_text` | `value` | `name` (JSON pointer) |
/// | `multipart.filenames` | `multipart_filenames` | `value` (file name) | `name` (part name) |
/// | `multipart.partHeaders` | `multipart_part_headers` | `value` (header line) | `name` (part name) |
/// | `client.ip` | `client_ip` | the client address as text (`198.51.100.7`, `2001:db8::1`) | none |
/// | `query.raw` | `query_raw` | the raw query string after the first `?`, undecoded | none |
/// | `uri.raw` | `uri_raw` | the raw request target (`/a/b?x=1`) as received | none |
///
/// Selectors (`query.values:id`, `headers.values:/^x-/`) and exclusions
/// (`!cookies.values:/^_ga/`) test the pair's `name`: the parameter, header or cookie name, or
/// the JSON pointer for body fields. Form fields (`application/x-www-form-urlencoded`) and
/// multipart text parts are body fields named `/<name>` (the field name as a one-segment JSON
/// pointer, repeated fields keep the same name), so `body.freeText:/<name>` selects them like
/// ModSecurity's `ARGS:<name>`.
///
/// Findings on `client.ip` are reported at [`fastwaf_core::Location::ClientIp`], on `query.raw`
/// at `Query` and on `uri.raw` at `Path`, without a field path.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestFields<'a> {
    /// Request method.
    pub method: Option<&'a [u8]>,
    /// Raw path without the query.
    pub path_raw: Option<&'a [u8]>,
    /// Normalized path.
    pub path_normalized: Option<&'a [u8]>,
    /// Normalized path segments.
    pub path_segments: &'a [&'a [u8]],
    /// Query parameters, decoded, duplicates kept.
    pub query: &'a [Pair<'a>],
    /// Headers, names lowercase, duplicates kept.
    pub headers: &'a [Pair<'a>],
    /// Cookies.
    pub cookies: &'a [Pair<'a>],
    /// Raw body (only for text bodies without a structured parser).
    pub body_raw: Option<&'a [u8]>,
    /// Body member names: `name` = JSON pointer of the member, `value` = the member name.
    pub body_names: &'a [Pair<'a>],
    /// Body free-text strings: `name` = JSON pointer, `value` = the string.
    pub body_free_text: &'a [Pair<'a>],
    /// Multipart file names: `name` = part name, `value` = file name.
    pub multipart_filenames: &'a [Pair<'a>],
    /// Multipart part headers: `name` = part name, `value` = header line.
    pub multipart_part_headers: &'a [Pair<'a>],
    /// Client address as text (the address the gateway reports for the downstream peer).
    pub client_ip: Option<&'a [u8]>,
    /// Raw query string after the first `?`, undecoded (`None` when the target has no `?`).
    pub query_raw: Option<&'a [u8]>,
    /// Raw request target as received (`:path` including the query).
    pub uri_raw: Option<&'a [u8]>,
}

/// Which rules run and which count (computed once per policy, not per request).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleFilter {
    /// Rules with paranoia ≤ this run (1–4).
    pub detection_paranoia: u8,
    /// Rules with paranoia ≤ this count toward the threshold (others are `counted: false`).
    pub blocking_paranoia: u8,
    /// Families switched off.
    pub disabled_families: BTreeSet<Family>,
    /// Rule ids switched off. An id `X` also switches off the split rule `X.full` (a CRS
    /// `multiMatch` rule split by the transpiler); `X.full` alone switches off only the split
    /// rule.
    pub disabled_rules: BTreeSet<String>,
}

impl RuleFilter {
    /// Only paranoia levels, nothing disabled.
    pub fn paranoia(detection: u8, blocking: u8) -> Self {
        RuleFilter {
            detection_paranoia: detection,
            blocking_paranoia: blocking,
            disabled_families: BTreeSet::new(),
            disabled_rules: BTreeSet::new(),
        }
    }

    /// From a policy's signature settings (families mapped to `false` are disabled).
    pub fn from_signature_ir(sig: &SignatureIr) -> Self {
        RuleFilter {
            detection_paranoia: sig.detection_pl,
            blocking_paranoia: sig.blocking_pl,
            disabled_families: if sig.enabled {
                sig.families
                    .iter()
                    .filter(|(_, on)| !**on)
                    .map(|(f, _)| *f)
                    .collect()
            } else {
                Family::ALL.into_iter().collect()
            },
            disabled_rules: sig.disabled_rules.clone(),
        }
    }
}

/// A filtered view of one [`CompiledRuleSet`] (contract §4.3: "filtered view by
/// PL/families/disabled ids").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSelection {
    owner: u64,
    active: Vec<u64>,
    blocking_paranoia: u8,
    unknown_disabled: Vec<String>,
}

impl RuleSelection {
    /// Disabled rule ids that name no rule of the set (for `policy.exclusionUnknownRule`-style
    /// warnings).
    pub fn unknown_disabled(&self) -> &[String] {
        &self.unknown_disabled
    }

    /// Number of active rules.
    pub fn active_count(&self) -> usize {
        self.active.iter().map(|w| w.count_ones() as usize).sum()
    }

    fn is_active(&self, r: u32) -> bool {
        bit(&self.active, r)
    }

    /// Switches off the rule `id` of `set` in this selection (a per-request narrowing, for
    /// example a virtual patch whose scope the request does not match). Returns false when the
    /// selection was made for another set or the set has no such rule.
    pub fn deactivate(&mut self, set: &CompiledRuleSet, id: &str) -> bool {
        if self.owner != set.id {
            return false;
        }
        match set.index_of(id) {
            Some(r) => {
                if let Some(w) = self.active.get_mut((r / 64) as usize) {
                    *w &= !(1u64 << (r % 64));
                }
                true
            }
            None => false,
        }
    }

    /// This selection narrowed to the rule `id` of `set`; `None` when the rule is not active.
    pub fn only(&self, set: &CompiledRuleSet, id: &str) -> Option<RuleSelection> {
        let r = set
            .index_of(id)
            .filter(|r| self.owner == set.id && self.is_active(*r))?;
        let mut active = vec![0; self.active.len()];
        set_bit(&mut active, r);
        Some(RuleSelection {
            owner: self.owner,
            active,
            blocking_paranoia: self.blocking_paranoia,
            unknown_disabled: Vec::new(),
        })
    }
}

/// A match of a rule in one field, before it is reported.
#[derive(Clone, Copy, Debug)]
pub struct FieldHit<'a> {
    /// Rule id.
    pub rule: &'a str,
    /// Tags of the rule.
    pub tags: &'a [String],
    /// Family of the rule.
    pub family: &'a str,
    /// Where the field is.
    pub location: Location,
    /// Field path, in full (a finding may hold only its first [`MAX_FIELD_PATH_BYTES`]).
    pub field: Option<&'a str>,
}

/// Why a match does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suppressed<'a> {
    /// `excluded_by` of the finding.
    pub label: &'a str,
    /// The rule is suppressed in every field of this request, so it need not look further.
    pub everywhere: bool,
}

/// The exclusions in force for one request, asked for each match while the rules run.
pub trait FieldExclusions {
    /// The exclusion that suppresses this match, if any.
    fn suppressed(&self, hit: &FieldHit<'_>) -> Option<Suppressed<'_>>;
}

fn bit(words: &[u64], r: u32) -> bool {
    words
        .get((r / 64) as usize)
        .is_some_and(|w| w & (1u64 << (r % 64)) != 0)
}

fn set_bit(words: &mut [u64], r: u32) {
    if let Some(w) = words.get_mut((r / 64) as usize) {
        *w |= 1u64 << (r % 64);
    }
}

/// Why an evaluation stopped early. It maps to [`Reason::BudgetExceeded`] and the policy's
/// failure mode; findings pushed before the stop are kept.
///
/// An `engine: backtrack` rule that hits its backtrack limit is not an error: the rule counts
/// as not matching that field and its id is recorded in
/// [`ScanState::backtrack_limited`] (for a metric and an audit note).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalError {
    /// The request budget (bytes scanned, regex calls, CPU time or wall time) is exhausted.
    BudgetExceeded,
}

impl EvalError {
    /// The verdict reason.
    pub fn reason(&self) -> Reason {
        Reason::BudgetExceeded
    }

    /// As the core inspection error.
    pub fn to_inspect_error(&self) -> InspectError {
        InspectError::BudgetExceeded
    }
}

impl std::fmt::Display for EvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EvalError::BudgetExceeded => f.write_str("request budget exceeded"),
        }
    }
}

impl std::error::Error for EvalError {}

/// Which limit of a [`ScanBudget`] stopped an evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetLimit {
    /// Bytes read by transforms and scanned by matchers.
    Bytes,
    /// Regex calls.
    RegexCalls,
    /// CPU time of the evaluating thread ([`ScanBudget::with_segment`]).
    CpuTime,
    /// The caller gave up ([`ScanBudget::with_cancel`]).
    Cancelled,
    /// Wall-clock deadline or ceiling ([`ScanBudget::with_deadline`],
    /// [`ScanBudget::with_segment`]).
    WallClock,
}

/// One synchronous evaluation segment on one thread: the CPU time and the wall time it may
/// still use, measured from its start, and the thread CPU clock at its start.
#[derive(Clone, Copy, Debug)]
struct Segment {
    wall_start: Instant,
    cpu_start: Option<Duration>,
    cpu_left: Duration,
    wall_left: Duration,
}

impl Segment {
    /// CPU time used after `wall` of wall time: the thread CPU time since the start, or the
    /// wall time without a thread CPU clock.
    fn cpu_used(&self, wall: Duration) -> Duration {
        match (self.cpu_start, crate::clock::thread_cpu_time()) {
            (Some(a), Some(b)) => b.saturating_sub(a).min(wall),
            _ => wall,
        }
    }
}

/// Per-request matching budget: bytes read by transforms and scanned by matchers, regex calls,
/// and optionally time. Share one budget between steps 5 and 7 (and the virtual patch step) so
/// the limit is per request.
///
/// The time is looked at before the next piece of work once [`Self::TIME_CHECK_EVERY`] charges
/// or [`Self::WORK_PER_LOOK`] of work passed since the last look, after every call of a detector
/// that is not built in or reads [`Self::WORK_PER_LOOK`] or more, and inside every scan that can
/// take longer than a few milliseconds: the built-in detectors, the regex engines and phrase
/// searches with many matches. An evaluation therefore ends within milliseconds after its time.
/// A look reads the monotonic clock (tens of nanoseconds) and the cancel flag.
///
/// Time is bounded either by a plain wall-clock deadline ([`Self::with_deadline`]) or per
/// synchronous segment ([`Self::with_segment`]): the CPU time the evaluating thread consumes
/// ([`crate::clock::thread_cpu_time`]) and, as a much larger safety net, the wall time. Other
/// threads' work on a shared CPU does not count against the CPU limit. A thread cannot use
/// more CPU than wall time, so the thread CPU clock (one reading costs a system call) is read
/// during a segment only once its wall time has passed the CPU time left, and at its end
/// ([`Self::segment_cpu`]) only when it ran longer than [`Self::CPU_CLOCK_AFTER`]; a shorter
/// segment is charged its wall time.
#[derive(Clone, Debug)]
pub struct ScanBudget {
    max_bytes: u64,
    max_regex_calls: u64,
    bytes: u64,
    regex_calls: u64,
    deadline: Option<Instant>,
    segment: Option<Segment>,
    cancel: Option<Arc<AtomicBool>>,
    unlooked: u64,
    exhausted: Option<BudgetLimit>,
}

impl ScanBudget {
    /// Bytes allowed per millisecond of `timeouts.requestCpuBudget`.
    pub const BYTES_PER_MS: u64 = 4 * 1024 * 1024;
    /// Regex calls allowed per millisecond of `timeouts.requestCpuBudget`.
    pub const REGEX_CALLS_PER_MS: u64 = 20_000;
    /// Most charges between two time checks (a clock read each); one charge is one scan or regex
    /// call of one field, so this is microseconds of work.
    pub const TIME_CHECK_EVERY: u32 = 64;
    /// Work between two time checks: bytes read, or automaton steps divided by
    /// [`Self::STEPS_PER_WORK`].
    pub const WORK_PER_LOOK: u64 = 32 * 1024;
    /// What a charge counts as besides its bytes.
    const WORK_PER_CHARGE: u64 = Self::WORK_PER_LOOK / Self::TIME_CHECK_EVERY as u64;
    /// Automaton steps that count as one byte of work.
    pub const STEPS_PER_WORK: u64 = 64;
    /// Segment wall time from which [`Self::segment_cpu`] reads the thread CPU clock.
    pub const CPU_CLOCK_AFTER: Duration = Duration::from_millis(1);

    /// A budget with explicit limits and no time bound.
    pub fn new(max_bytes: u64, max_regex_calls: u64) -> Self {
        ScanBudget {
            max_bytes,
            max_regex_calls,
            bytes: 0,
            regex_calls: 0,
            deadline: None,
            segment: None,
            cancel: None,
            unlooked: 0,
            exhausted: None,
        }
    }

    /// No limits (tests and offline tools).
    pub fn unlimited() -> Self {
        Self::new(u64::MAX, u64::MAX)
    }

    /// Limits derived from `timeouts.requestCpuBudget` in milliseconds via
    /// [`Self::BYTES_PER_MS`] and [`Self::REGEX_CALLS_PER_MS`]. Add [`Self::with_segment`]
    /// for the time bound as well.
    pub fn from_cpu_budget_ms(ms: u64) -> Self {
        Self::new(
            ms.saturating_mul(Self::BYTES_PER_MS),
            ms.saturating_mul(Self::REGEX_CALLS_PER_MS),
        )
    }

    /// Adds a wall-clock deadline.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Adds a flag that ends the evaluation once it is set: the caller no longer waits.
    pub fn with_cancel(mut self, cancel: Option<Arc<AtomicBool>>) -> Self {
        self.cancel = cancel;
        self
    }

    /// Starts a synchronous evaluation segment on the calling thread, replacing the previous
    /// one: from `wall_start` on this thread may use `cpu_left` of CPU time and `wall_left` of
    /// wall time. `cpu_start` is [`crate::clock::thread_cpu_time`] read at `wall_start` on this
    /// thread (`None` counts wall time as CPU time). The segment must not move to another
    /// thread.
    pub fn with_segment(
        mut self,
        wall_start: Instant,
        cpu_start: Option<Duration>,
        cpu_left: Duration,
        wall_left: Duration,
    ) -> Self {
        self.segment = Some(Segment {
            wall_start,
            cpu_start,
            cpu_left,
            wall_left,
        });
        self
    }

    /// Adds `cpu` to what the current segment may use, and the bytes and calls that belong to it.
    pub fn extend(&mut self, cpu: Duration) {
        if let Some(s) = &mut self.segment {
            s.cpu_left = s.cpu_left.saturating_add(cpu);
        }
        let ms = u64::try_from(cpu.as_millis()).unwrap_or(u64::MAX);
        self.max_bytes = self
            .max_bytes
            .saturating_add(ms.saturating_mul(Self::BYTES_PER_MS));
        self.max_regex_calls = self
            .max_regex_calls
            .saturating_add(ms.saturating_mul(Self::REGEX_CALLS_PER_MS));
    }

    /// CPU time the current segment used so far, read on the segment's thread: its wall time
    /// while that is under [`Self::CPU_CLOCK_AFTER`], else the thread CPU time since its start.
    /// `None` without a segment.
    pub fn segment_cpu(&self) -> Option<Duration> {
        let s = self.segment.as_ref()?;
        let wall = s.wall_start.elapsed();
        if wall < Self::CPU_CLOCK_AFTER {
            return Some(wall);
        }
        Some(s.cpu_used(wall))
    }

    fn time_exhausted(&self) -> Option<BudgetLimit> {
        if self
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(AtomicOrdering::Relaxed))
        {
            return Some(BudgetLimit::Cancelled);
        }
        if self.deadline.is_none() && self.segment.is_none() {
            return None;
        }
        let now = Instant::now();
        if self.deadline.is_some_and(|d| now >= d) {
            return Some(BudgetLimit::WallClock);
        }
        let s = self.segment.as_ref()?;
        let wall = now.saturating_duration_since(s.wall_start);
        if wall >= s.wall_left {
            return Some(BudgetLimit::WallClock);
        }
        if wall < s.cpu_left {
            return None;
        }
        (s.cpu_used(wall) >= s.cpu_left).then_some(BudgetLimit::CpuTime)
    }

    /// Charges work. Returns [`EvalError::BudgetExceeded`] once any limit is passed; after that
    /// every charge fails.
    pub fn charge(&mut self, bytes: u64, regex_calls: u64) -> Result<(), EvalError> {
        if self.exhausted.is_some() {
            return Err(EvalError::BudgetExceeded);
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.regex_calls = self.regex_calls.saturating_add(regex_calls);
        if self.bytes > self.max_bytes {
            self.exhausted = Some(BudgetLimit::Bytes);
            return Err(EvalError::BudgetExceeded);
        }
        if self.regex_calls > self.max_regex_calls {
            self.exhausted = Some(BudgetLimit::RegexCalls);
            return Err(EvalError::BudgetExceeded);
        }
        self.unlooked = self.unlooked.saturating_add(Self::WORK_PER_CHARGE);
        if self.unlooked >= Self::WORK_PER_LOOK {
            self.check_time()?;
        }
        self.unlooked = self.unlooked.saturating_add(bytes);
        Ok(())
    }

    /// Counts work that is not charged, such as matches of a phrase search; the time is looked
    /// at once enough of it passed.
    pub(crate) fn work(&mut self, n: u64) -> Result<(), EvalError> {
        self.unlooked = self.unlooked.saturating_add(n);
        if self.unlooked >= Self::WORK_PER_LOOK {
            return self.check_time();
        }
        Ok(())
    }

    /// True once the evaluation has to end: the question of a scan that runs.
    pub fn is_over(&self) -> bool {
        self.exhausted.is_some() || self.time_exhausted().is_some()
    }

    /// The error of a scan that ended because [`Self::is_over`] was true.
    pub(crate) fn over(&mut self) -> EvalError {
        if self.check_time().is_ok() {
            self.exhausted = Some(BudgetLimit::WallClock);
        }
        EvalError::BudgetExceeded
    }

    /// Runs `re` on `v`, charged as one regex call over `v`.
    pub fn regex(&mut self, re: &BoundedRegex, v: &[u8]) -> Result<bool, EvalError> {
        self.charge(v.len() as u64, 1)?;
        self.steps(re.steps(v.len()));
        match re.is_match(v, &|| self.is_over()) {
            Ok(found) => Ok(found),
            Err(_) => Err(self.over()),
        }
    }

    /// Runs the set `re` on `v`, charged as one regex call over `v`.
    pub(crate) fn regex_set(
        &mut self,
        re: &BoundedRegex,
        v: &[u8],
        set: &mut PatternSet,
    ) -> Result<(), EvalError> {
        self.charge(v.len() as u64, 1)?;
        self.steps(re.steps(v.len()));
        match re.which(v, set, &|| self.is_over()) {
            Ok(()) => Ok(()),
            Err(_) => Err(self.over()),
        }
    }

    fn steps(&mut self, n: u64) {
        self.unlooked = self
            .unlooked
            .saturating_add(n.min(DIRECT_STEPS) / Self::STEPS_PER_WORK);
    }

    /// Checks the time limits now, regardless of the charge count; for work that charges
    /// nothing while it runs (plugin detectors). Fails like [`Self::charge`].
    pub fn check_time(&mut self) -> Result<(), EvalError> {
        if self.exhausted.is_some() {
            return Err(EvalError::BudgetExceeded);
        }
        self.unlooked = 0;
        if let Some(limit) = self.time_exhausted() {
            self.exhausted = Some(limit);
            return Err(EvalError::BudgetExceeded);
        }
        Ok(())
    }

    /// Bytes charged so far.
    pub fn bytes_scanned(&self) -> u64 {
        self.bytes
    }

    /// Regex calls charged so far.
    pub fn regex_calls(&self) -> u64 {
        self.regex_calls
    }

    /// True once a limit was passed.
    pub fn is_exhausted(&self) -> bool {
        self.exhausted.is_some()
    }

    /// The limit that was passed first, if any.
    pub fn exhausted_by(&self) -> Option<BudgetLimit> {
        self.exhausted
    }
}

/// Per-request scratch state: transform buffers, matcher scratch and the set of rules that
/// already fired. Use one per request and compiled rule set, across steps 5 and 7; it resets
/// itself when used with a different rule set. Reusing it for another request needs
/// [`ScanState::reset`].
#[derive(Debug, Default)]
pub struct ScanState {
    owner: u64,
    matched: Vec<u64>,
    /// Rules with a reported match that an exclusion suppressed in its field.
    suppressed: Vec<u64>,
    /// Incremented whenever a rule fires: the live rule set is the same while it is unchanged.
    generation: u64,
    chains: ChainMemo,
    scratch: Scratch,
    merged: MergedScan,
    memo: Memo,
    live: LiveCounts,
}

/// Per group matcher, how many of its rules are live (active and not fired yet), for the
/// selection and [`ScanState::generation`] it was computed for.
#[derive(Debug, Default)]
struct LiveCounts {
    valid: Option<u64>,
    counts: Vec<MatcherLive>,
    /// Per target kind: some group has a live rule.
    kinds: Vec<bool>,
}

#[derive(Clone, Copy, Debug, Default)]
struct MatcherLive {
    any: bool,
    set: bool,
    pm: u32,
    prefilter: u32,
}

impl LiveCounts {
    fn refresh(
        &mut self,
        set: &CompiledRuleSet,
        sel: &RuleSelection,
        matched: &[u64],
        generation: u64,
    ) {
        if self.valid == Some(generation) {
            return;
        }
        let live = |r: &u32| sel.is_active(*r) && !bit(matched, *r);
        self.counts.clear();
        self.counts.extend(set.matchers.iter().map(|m| {
            MatcherLive {
                any: m.members.iter().any(live),
                set: m.set.as_ref().is_some_and(|s| s.rules.iter().any(live)),
                pm: m
                    .pm
                    .as_ref()
                    .map_or(0, |p| p.rules.iter().filter(|r| live(r)).count() as u32),
                prefilter: m
                    .prefilter
                    .as_ref()
                    .map_or(0, |p| p.rules.iter().filter(|r| live(r)).count() as u32),
            }
        }));
        let counts = &self.counts;
        self.kinds.clear();
        self.kinds.extend(
            set.targets
                .iter()
                .map(|refs| refs.iter().any(|g| counts[g.matcher as usize].any)),
        );
        self.valid = Some(generation);
    }
}

/// Counts the matches of a phrase search for the budget: phrases that contain each other give
/// many matches for one byte.
#[derive(Default)]
struct Matches(u64);

impl Matches {
    const PER_WORK: u64 = 1024;

    fn count(&mut self, n: usize, budget: &mut ScanBudget) -> Result<(), EvalError> {
        self.0 += 1 + n as u64;
        if self.0 < Self::PER_WORK {
            return Ok(());
        }
        budget.work(std::mem::take(&mut self.0))
    }
}

/// Candidates of one merged prefilter scan of a field value: sorted, distinct slots.
#[derive(Debug, Default)]
struct MergedScan {
    seen: Vec<bool>,
    hits: Vec<u32>,
}

impl MergedScan {
    fn scan(
        &mut self,
        mp: &MergedPrefilter,
        v: &[u8],
        budget: &mut ScanBudget,
    ) -> Result<(), EvalError> {
        let total = mp.offsets.last().copied().unwrap_or(0) as usize;
        if self.seen.len() < total {
            self.seen.resize(total, false);
        }
        self.hits.clear();
        let mut matches = Matches::default();
        let mut result = Ok(());
        for mat in mp.ac.find_overlapping_iter(v) {
            let slots = mp.pattern_slots(mat.pattern().as_usize());
            result = matches.count(slots.len(), budget);
            if result.is_err() {
                break;
            }
            for &slot in slots {
                let seen = &mut self.seen[slot as usize];
                if !*seen {
                    *seen = true;
                    self.hits.push(slot);
                }
            }
        }
        for &h in &self.hits {
            self.seen[h as usize] = false;
        }
        self.hits.sort_unstable();
        result
    }

    /// The candidates of the group whose slots are `lo..hi`.
    fn range(&self, lo: u32, hi: u32) -> &[u32] {
        let a = self.hits.partition_point(|&h| h < lo);
        let b = self.hits.partition_point(|&h| h < hi);
        &self.hits[a..b]
    }
}

#[derive(Debug, Default)]
struct Scratch {
    hits: Vec<u32>,
    cand: Vec<bool>,
    locals: Vec<u32>,
    patset: Option<PatternSet>,
    limited: Vec<String>,
    /// See [`ScanState::ended_by`].
    ended_by: Option<String>,
    rec: Recorder,
    explain: Explain,
}

/// Match metadata settings and count of one state (contract §15.12.3).
#[derive(Debug, Default)]
struct Explain {
    /// Match metadata the detectors returned with their hits in the current field (rule
    /// index, metadata), taken by [`CompiledRuleSet::report`] so a detector does not run twice.
    detected: Vec<(u32, Box<MatchMeta>)>,
    /// Findings given match metadata so far.
    count: usize,
    /// Payload capture: most snippet bytes (0: off).
    capture: usize,
    /// Match metadata off.
    off: bool,
}

impl Explain {
    /// Most findings per state that get match metadata.
    const MAX: usize = 64;
}

/// The values a rule fired on: the raw field value and the chain output it saw, and the
/// group it fired in (for `pm` phrases).
#[derive(Clone, Copy)]
struct Fired<'v> {
    raw: &'v [u8],
    val: &'v [u8],
    group: Option<&'v GroupMatcher>,
}

/// Name of the header field under which the engine passes the values of vendor cookies that
/// it does not scan as cookies, so that rules reading every header value still see them. No
/// HTTP header can have this name (`:` is not a token character).
pub const VENDOR_COOKIE_FIELD: &[u8] = b"cookie:vendor";

/// Header names whose values are never captured.
const NEVER_CAPTURE_HEADERS: [&[u8]; 5] = [
    b"authorization",
    b"cookie",
    VENDOR_COOKIE_FIELD,
    b"proxy-authorization",
    b"x-api-key",
];

fn severity_name(s: fastwaf_ir::RuleSeverity) -> &'static str {
    match s {
        fastwaf_ir::RuleSeverity::Critical => "critical",
        fastwaf_ir::RuleSeverity::Error => "error",
        fastwaf_ir::RuleSeverity::Warning => "warning",
        fastwaf_ir::RuleSeverity::Notice => "notice",
    }
}

fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn lossy_cut(b: &[u8], max: usize) -> String {
    let s = String::from_utf8_lossy(&b[..b.len().min(max)]).into_owned();
    s.chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect()
}

/// One step of a recorded field evaluation (see [`Memo`]).
#[derive(Clone, Copy, Debug)]
enum Step {
    /// Budget charged by the evaluation since the previous step: bytes and regex calls.
    Charge(u64, u64),
    /// A `detect` rule run on the output of the chain of group `gpos`, charged `len` bytes;
    /// `known` is its outcome when the detector depends on the value only
    /// ([`fastwaf_core::CompiledDetector::value_only`]), so a replay need not run it again.
    Detect {
        gpos: u32,
        rule: u32,
        len: u64,
        known: Option<bool>,
    },
    /// End of a group with `detect` rules: its hits are reported here.
    Flush,
}

/// Records the steps of one field evaluation while it runs: the budget charged between
/// `detect` rules, and the `detect` rules themselves.
#[derive(Debug, Default)]
struct Recorder {
    on: bool,
    steps: Vec<Step>,
    mark: (u64, u64),
    gpos: u32,
    group_detects: bool,
}

impl Recorder {
    fn start(&mut self, on: bool, budget: &ScanBudget) {
        self.on = on;
        self.steps.clear();
        self.mark = (budget.bytes_scanned(), budget.regex_calls());
        self.group_detects = false;
    }

    /// Adds the budget charged since the last mark as one step.
    fn sync(&mut self, budget: &ScanBudget) {
        let now = (budget.bytes_scanned(), budget.regex_calls());
        let delta = (now.0 - self.mark.0, now.1 - self.mark.1);
        if delta != (0, 0) {
            self.steps.push(Step::Charge(delta.0, delta.1));
        }
        self.mark = now;
    }
}

/// Field evaluations recorded within one [`CompiledRuleSet::evaluate`] call, for repeated
/// values (JSON member names, enumerations, tags).
///
/// Evaluating a field is a deterministic function of the target kind, the value, the live
/// rule set (active and not yet fired) and, for groups with a selector, the field name. For
/// target kinds whose groups have no selector, an evaluation of value `v` that produced no hit
/// is recorded as its sequence of budget charges, interleaved with its `detect` rules
/// ([`Step`]). A later field of the same kind with the same value, evaluated while no rule
/// has fired since (same [`ScanState::generation`]), would do exactly the same work with the
/// same outcome; it replays the record instead: the same charges in the same order (adjacent
/// charges merged), and the `detect` rules run for real on the same chain outputs, since a
/// detector plugin may look at the field name; the recorded outcome is reused instead for a
/// detector that depends on the value only (the built-in `sqli` and `xss`,
/// [`fastwaf_core::CompiledDetector::value_only`]). Bounded by [`Memo::MAX_ENTRIES`],
/// [`Memo::MAX_KEY_BYTES`] and [`Memo::MAX_STEPS`]; values longer than
/// [`Memo::MAX_VALUE_LEN`] are not recorded.
#[derive(Debug, Default)]
struct Memo {
    table: std::collections::HashMap<u64, u32, std::hash::BuildHasherDefault<IdHasher>>,
    keys: Vec<u8>,
    entries: Vec<MemoEntry>,
    steps: Vec<Step>,
}

#[derive(Clone, Copy, Debug)]
struct MemoEntry {
    kind: u8,
    key: (u32, u32),
    generation: u64,
    steps: (u32, u32),
}

impl Memo {
    const MAX_VALUE_LEN: usize = 512;
    const MAX_ENTRIES: usize = 4096;
    const MAX_KEY_BYTES: usize = 256 * 1024;
    const MAX_STEPS: usize = 64 * 1024;

    fn clear(&mut self) {
        if !self.entries.is_empty() {
            self.table.clear();
            self.keys.clear();
            self.entries.clear();
            self.steps.clear();
        }
    }

    /// Reserves room for about `fields` recorded fields at once, so that a large request does
    /// not grow the tables by repeated doubling.
    fn reserve(&mut self, fields: usize) {
        let n = fields.min(Self::MAX_ENTRIES);
        if self.entries.capacity() >= n {
            return;
        }
        self.table.reserve(n);
        self.entries.reserve(n);
        self.keys.reserve((16 * n).min(Self::MAX_KEY_BYTES));
        self.steps.reserve((8 * n).min(Self::MAX_STEPS));
    }

    fn hash(kind: TargetKind, v: &[u8]) -> u64 {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = (kind.index() as u64 + 1).wrapping_mul(K) ^ v.len() as u64;
        let (chunks, rest) = v.as_chunks::<8>();
        for c in chunks {
            h = (h.rotate_left(5) ^ u64::from_le_bytes(*c)).wrapping_mul(K);
        }
        let mut tail = [0u8; 8];
        tail[..rest.len()].copy_from_slice(rest);
        h = (h.rotate_left(5) ^ u64::from_le_bytes(tail)).wrapping_mul(K);
        h ^ (h >> 29)
    }

    /// The entry index for `(kind, v)` (hash `h`) if one is stored, whatever its generation.
    fn find(&self, h: u64, kind: TargetKind, v: &[u8]) -> Option<usize> {
        let i = *self.table.get(&h)? as usize;
        let e = &self.entries[i];
        let key = &self.keys[e.key.0 as usize..e.key.1 as usize];
        (e.kind == kind.index() as u8 && key == v).then_some(i)
    }

    /// The steps recorded for `(kind, v)` (hash `h`) at `generation`.
    fn lookup(&self, h: u64, kind: TargetKind, v: &[u8], generation: u64) -> Option<(u32, u32)> {
        if self.entries.is_empty() {
            return None;
        }
        let e = &self.entries[self.find(h, kind, v)?];
        (e.generation == generation).then_some(e.steps)
    }

    fn insert(&mut self, h: u64, kind: TargetKind, v: &[u8], generation: u64, steps: &[Step]) {
        if self.steps.len() + steps.len() > Self::MAX_STEPS {
            return;
        }
        let at = (
            self.steps.len() as u32,
            (self.steps.len() + steps.len()) as u32,
        );
        if let Some(i) = self.find(h, kind, v) {
            self.steps.extend_from_slice(steps);
            let e = &mut self.entries[i];
            e.generation = generation;
            e.steps = at;
            return;
        }
        if self.table.contains_key(&h)
            || self.entries.len() >= Self::MAX_ENTRIES
            || self.keys.len() + v.len() > Self::MAX_KEY_BYTES
        {
            return;
        }
        let key = (self.keys.len() as u32, (self.keys.len() + v.len()) as u32);
        self.keys.extend_from_slice(v);
        self.steps.extend_from_slice(steps);
        self.table.insert(h, self.entries.len() as u32);
        self.entries.push(MemoEntry {
            kind: kind.index() as u8,
            key,
            generation,
            steps: at,
        });
    }
}

/// Hasher for keys that already are hashes.
#[derive(Debug, Default)]
struct IdHasher(u64);

impl std::hash::Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = (self.0 << 8) | u64::from(*b);
        }
    }

    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

impl ScanState {
    /// Takes back that the rule `id` of `set` fired, so that it looks at later fields again.
    pub fn unfire(&mut self, set: &CompiledRuleSet, id: &str) {
        if let Some(r) = set.index_of(id).filter(|_| self.owner == set.id)
            && let Some(w) = self.matched.get_mut(r as usize / 64)
        {
            *w &= !(1 << (r % 64));
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// Fresh state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Forgets which rules fired and which hit their backtrack limit (keeps buffers), for the
    /// next request.
    pub fn reset(&mut self) {
        self.owner = 0;
        self.scratch.explain.count = 0;
        self.matched.clear();
        self.suppressed.clear();
        self.scratch.limited.clear();
        self.scratch.ended_by = None;
        self.memo.clear();
        self.live.valid = None;
    }

    /// Ids of the `engine: backtrack` rules that hit their backtrack limit on at least one field
    /// since the state was created or reset, in first-hit order, each once. Such a rule counted
    /// as not matching that field; the request was not failed for it.
    pub fn backtrack_limited(&self) -> &[String] {
        &self.scratch.limited
    }

    /// The backtracking rule that ended the evaluation with [`EvalError::BudgetExceeded`]: the
    /// field is too long for its pattern, or the time was over during its search.
    pub fn ended_by(&self) -> Option<&str> {
        self.scratch.ended_by.as_deref()
    }

    /// Payload capture (contract §15.12.5): findings with a match position keep a plaintext
    /// snippet of at most `max_bytes` around the match (0 turns it off). Never for cookie
    /// values or the `authorization`, `cookie`, `proxy-authorization` and `x-api-key` headers.
    pub fn set_capture(&mut self, max_bytes: usize) {
        self.scratch.explain.capture = max_bytes.min(256);
    }

    /// Turns match metadata off (it is on by default; measurements and differential tests).
    pub fn set_match_metadata(&mut self, on: bool) {
        self.scratch.explain.off = !on;
    }

    fn prepare(&mut self, set: &CompiledRuleSet) {
        if self.owner != set.id {
            self.owner = set.id;
            self.generation = self.generation.wrapping_add(1);
            self.matched.clear();
            self.matched.resize(set.rules.len().div_ceil(64), 0);
            self.suppressed.clear();
            self.scratch.patset = (set.max_set_len > 0).then(|| PatternSet::new(set.max_set_len));
            self.scratch.cand.clear();
            self.scratch.cand.resize(set.max_prefiltered, false);
            self.scratch.limited.clear();
            self.scratch.ended_by = None;
        }
    }
}

/// The set of bytes of one value, for single-byte prefilter literals.
struct ByteSet([u64; 4]);

impl ByteSet {
    fn of(v: &[u8]) -> Self {
        let mut set = [0u64; 4];
        for &b in v {
            set[usize::from(b >> 6)] |= 1 << (b & 63);
        }
        ByteSet(set)
    }

    #[cfg(test)]
    fn has(&self, b: u8) -> bool {
        (self.0[usize::from(b >> 6)] >> (b & 63)) & 1 != 0
    }

    /// True if the value has at least one byte of every clause.
    fn meets(&self, clauses: &[ByteClass]) -> bool {
        clauses.iter().all(|c| {
            (c[0] & self.0[0]) | (c[1] & self.0[1]) | (c[2] & self.0[2]) | (c[3] & self.0[3]) != 0
        })
    }

    /// True if the one-byte literal `b` occurs the way the ASCII case-insensitive prefilter
    /// automaton would find it: `b` itself or, for an ASCII letter, its other case.
    #[cfg(test)]
    fn has_ascii_ci(&self, b: u8) -> bool {
        self.has(b) || (b.is_ascii_alphabetic() && self.has(b ^ 0x20))
    }
}

/// The byte set of the value a group scans, computed on first use and shared by every group
/// that scans the same value (the raw field value, or the current chain output).
struct ValueBytes<'s> {
    set: &'s mut Option<ByteSet>,
}

impl ValueBytes<'_> {
    /// The byte set of `v`.
    fn full(&mut self, v: &[u8]) -> &ByteSet {
        self.set.get_or_insert_with(|| ByteSet::of(v))
    }
}

/// A group's candidates from the merged scan of the raw value (valid for every chain output
/// equal to it up to ASCII case, see [`MergedPrefilter`]): prefilter slots (`lo..mid`)
/// and `pm` rule slots (`mid..`), see [`MergedPrefilter`].
struct MergedHits<'a> {
    prefilter: &'a [u32],
    pm: &'a [u32],
    lo: u32,
    mid: u32,
}

#[derive(Clone, Copy)]
enum PathKind<'a> {
    None,
    Name(&'a [u8]),
    Index(usize),
}

impl CompiledRuleSet {
    /// The filtered view for `filter`.
    pub fn select(&self, filter: &RuleFilter) -> RuleSelection {
        let mut active = vec![0u64; self.rules.len().div_ceil(64)];
        for (i, r) in self.rules.iter().enumerate() {
            if r.paranoia <= filter.detection_paranoia
                && !filter.disabled_families.contains(&r.family)
                && !filter.disabled_rules.contains(&r.id)
                && !split_base(&r.id).is_some_and(|b| filter.disabled_rules.contains(b))
            {
                set_bit(&mut active, i as u32);
            }
        }
        let unknown_disabled = filter
            .disabled_rules
            .iter()
            .filter(|id| self.index_of(id).is_none())
            .cloned()
            .collect();
        RuleSelection {
            owner: self.id,
            active,
            blocking_paranoia: filter.blocking_paranoia,
            unknown_disabled,
        }
    }

    /// Evaluates the active rules on `fields` and appends one [`Finding`] per rule that matched
    /// (kind `signature`, rule id, family, paranoia, severity score, `counted` = paranoia ≤
    /// blocking paranoia, location, field path, transform chain).
    ///
    /// Returns an error when the budget runs out; the caller maps it to `budget_exceeded` and the
    /// failure mode. A backtracking rule that hits its backtrack limit counts as not matching
    /// that field and is recorded in [`ScanState::backtrack_limited`]. A `selection` made for
    /// another rule set selects nothing.
    pub fn evaluate(
        &self,
        selection: &RuleSelection,
        fields: &RequestFields<'_>,
        state: &mut ScanState,
        budget: &mut ScanBudget,
        out: &mut Findings,
    ) -> Result<(), EvalError> {
        self.evaluate_with(selection, fields, None, state, budget, out)
    }

    /// Like [`Self::evaluate`], with the exclusions of the request: a match they suppress is
    /// reported with `excluded_by`, at most once per rule, and unless the rule is suppressed
    /// everywhere it goes on with the next field.
    pub fn evaluate_with(
        &self,
        selection: &RuleSelection,
        fields: &RequestFields<'_>,
        exclusions: Option<&dyn FieldExclusions>,
        state: &mut ScanState,
        budget: &mut ScanBudget,
        out: &mut Findings,
    ) -> Result<(), EvalError> {
        if selection.owner != self.id {
            return Ok(());
        }
        state.prepare(self);
        if exclusions.is_some() {
            state.suppressed.resize(self.rules.len().div_ceil(64), 0);
        }
        if selection.active.iter().all(|w| *w == 0) {
            return Ok(());
        }
        state.memo.clear();
        state
            .memo
            .reserve(fields.body_free_text.len() + fields.body_names.len() + fields.query.len());
        state.live.valid = None;
        for kind in TargetKind::ALL {
            if self.targets[kind.index()].is_empty() {
                continue;
            }
            match kind {
                TargetKind::Method => self.scalar(
                    kind,
                    fields.method,
                    selection,
                    exclusions,
                    state,
                    budget,
                    out,
                )?,
                TargetKind::PathRaw => self.scalar(
                    kind,
                    fields.path_raw,
                    selection,
                    exclusions,
                    state,
                    budget,
                    out,
                )?,
                TargetKind::PathNormalized => self.scalar(
                    kind,
                    fields.path_normalized,
                    selection,
                    exclusions,
                    state,
                    budget,
                    out,
                )?,
                TargetKind::BodyRaw => self.scalar(
                    kind,
                    fields.body_raw,
                    selection,
                    exclusions,
                    state,
                    budget,
                    out,
                )?,
                TargetKind::ClientIp => self.scalar(
                    kind,
                    fields.client_ip,
                    selection,
                    exclusions,
                    state,
                    budget,
                    out,
                )?,
                TargetKind::QueryRaw => self.scalar(
                    kind,
                    fields.query_raw,
                    selection,
                    exclusions,
                    state,
                    budget,
                    out,
                )?,
                TargetKind::UriRaw => self.scalar(
                    kind,
                    fields.uri_raw,
                    selection,
                    exclusions,
                    state,
                    budget,
                    out,
                )?,
                TargetKind::PathSegments => {
                    for (i, seg) in fields.path_segments.iter().enumerate() {
                        self.field(
                            kind,
                            b"",
                            seg,
                            PathKind::Index(i),
                            selection,
                            exclusions,
                            state,
                            budget,
                            out,
                        )?;
                    }
                }
                TargetKind::QueryNames | TargetKind::HeadersNames | TargetKind::CookiesNames => {
                    for p in pairs_of(kind, fields) {
                        self.field(
                            kind,
                            p.name,
                            p.name,
                            PathKind::Name(p.name),
                            selection,
                            exclusions,
                            state,
                            budget,
                            out,
                        )?;
                    }
                }
                _ => {
                    for p in pairs_of(kind, fields) {
                        self.field(
                            kind,
                            p.name,
                            p.value,
                            PathKind::Name(p.name),
                            selection,
                            exclusions,
                            state,
                            budget,
                            out,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scalar(
        &self,
        kind: TargetKind,
        value: Option<&[u8]>,
        sel: &RuleSelection,
        exclusions: Option<&dyn FieldExclusions>,
        state: &mut ScanState,
        budget: &mut ScanBudget,
        out: &mut Findings,
    ) -> Result<(), EvalError> {
        match value {
            Some(v) => self.field(
                kind,
                b"",
                v,
                PathKind::None,
                sel,
                exclusions,
                state,
                budget,
                out,
            ),
            None => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn field(
        &self,
        kind: TargetKind,
        name: &[u8],
        value: &[u8],
        path: PathKind<'_>,
        sel: &RuleSelection,
        exclusions: Option<&dyn FieldExclusions>,
        state: &mut ScanState,
        budget: &mut ScanBudget,
        out: &mut Findings,
    ) -> Result<(), EvalError> {
        state
            .live
            .refresh(self, sel, &state.matched, state.generation);
        if !state.live.kinds[kind.index()] {
            return Ok(());
        }
        let memo_on = self.memo_kinds[kind.index()] && value.len() <= Memo::MAX_VALUE_LEN;
        let hash = if memo_on { Memo::hash(kind, value) } else { 0 };
        if memo_on && let Some(at) = state.memo.lookup(hash, kind, value, state.generation) {
            return self.replay(
                kind, name, value, path, sel, exclusions, state, at, budget, out,
            );
        }
        let ScanState {
            matched,
            suppressed,
            generation,
            chains,
            scratch,
            merged,
            memo,
            live,
            ..
        } = state;
        let start_generation = *generation;
        scratch.rec.start(memo_on, budget);
        let merged_prefilter = self.merged[kind.index()].as_ref();
        let mut merged_ready = false;
        chains.start();
        let mut cur_chain = u32::MAX;
        let mut cur_state = 0u32;
        let mut bytes_state = (u32::MAX, u32::MAX);
        let mut raw_bytes: Option<ByteSet> = None;
        let mut out_bytes: Option<ByteSet> = None;
        for (gpos, g) in self.targets[kind.index()].iter().enumerate() {
            live.refresh(self, sel, matched, *generation);
            let counts = live.counts[g.matcher as usize];
            if !counts.any || value.len() < g.min_input {
                continue;
            }
            let m = &self.matchers[g.matcher as usize];
            if let Some(si) = g.selector
                && !self.selector_matches(si, name, budget)?
            {
                continue;
            }
            let chain = &self.chains[g.chain as usize];
            if g.chain != cur_chain {
                let (st, read) = timed!(
                    "chain",
                    g.chain as usize,
                    format!("transform chain {}", g.chain),
                    chains.apply(chain, value)
                );
                budget.charge(read, 0)?;
                cur_state = st;
                cur_chain = g.chain;
            }
            let val_is_raw = cur_state == 0;
            if !val_is_raw && bytes_state != (cur_state, chains.epoch) {
                out_bytes = None;
                bytes_state = (cur_state, chains.epoch);
            }
            let val = chains.value(cur_state, value);
            if val.len() < m.min_len {
                continue;
            }
            scratch.hits.clear();
            scratch.rec.gpos = gpos as u32;
            let mut bytes = ValueBytes {
                set: if val_is_raw {
                    &mut raw_bytes
                } else {
                    &mut out_bytes
                },
            };
            let merged_hits = match merged_prefilter {
                Some(mp)
                    if (val_is_raw || chains.case_of_input(cur_state))
                        && (m.pm.is_some()
                            || m.prefilter.as_ref().is_some_and(|p| p.ac.is_some())) =>
                {
                    if !merged_ready {
                        merged.scan(mp, value, budget)?;
                        merged_ready = true;
                    }
                    let (lo, hi) = (mp.offsets[gpos], mp.offsets[gpos + 1]);
                    let mid = lo + mp.pf_len[gpos];
                    Some(MergedHits {
                        prefilter: merged.range(lo, mid),
                        pm: merged.range(mid, hi),
                        lo,
                        mid,
                    })
                }
                _ => None,
            };
            if let Some(mh) = &merged_hits
                && mh.prefilter.is_empty()
                && mh.pm.is_empty()
                && !counts.set
                && m.direct.is_empty()
                && m.prefilter.as_ref().is_none_or(|p| {
                    p.always.is_empty()
                        && (p.byte_mask == [0; 4] || !bytes.full(val).meets(&[p.byte_mask]))
                })
            {
                // Nothing to run: charge the scans `eval_group` would charge.
                let scans = u64::from(counts.pm > 0) + u64::from(counts.prefilter > 0);
                budget.charge(scans * val.len() as u64, 0)?;
                continue;
            }
            timed!(
                "group",
                0,
                "group (all)".to_owned(),
                self.eval_group(
                    m,
                    counts,
                    kind,
                    val,
                    bytes,
                    merged_hits,
                    path,
                    sel,
                    matched,
                    scratch,
                    budget
                )
            )?;
            if !scratch.hits.is_empty() {
                scratch.rec.on = false;
                let hits = std::mem::take(&mut scratch.hits);
                let fired = Fired {
                    raw: value,
                    val,
                    group: Some(m),
                };
                let r = self.report(
                    &hits,
                    kind,
                    name,
                    path,
                    sel,
                    exclusions,
                    matched,
                    suppressed,
                    generation,
                    budget,
                    out,
                    Some(fired),
                    &mut scratch.explain,
                );
                scratch.explain.detected.clear();
                scratch.hits = hits;
                r?;
            } else if scratch.rec.group_detects {
                scratch.rec.sync(budget);
                scratch.rec.steps.push(Step::Flush);
                scratch.rec.group_detects = false;
            }
        }
        if scratch.rec.on && *generation == start_generation {
            scratch.rec.sync(budget);
            memo.insert(hash, kind, value, start_generation, &scratch.rec.steps);
        }
        scratch.rec.on = false;
        Ok(())
    }

    /// Reports the rules in `hits` that did not fire yet and are not excluded for this field,
    /// with match metadata from `fired` (the first [`Explain::MAX`] findings of the state).
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn report(
        &self,
        hits: &[u32],
        kind: TargetKind,
        name: &[u8],
        path: PathKind<'_>,
        sel: &RuleSelection,
        exclusions: Option<&dyn FieldExclusions>,
        matched: &mut [u64],
        suppressed: &mut [u64],
        generation: &mut u64,
        budget: &mut ScanBudget,
        out: &mut Findings,
        fired: Option<Fired<'_>>,
        explain: &mut Explain,
    ) -> Result<(), EvalError> {
        let mut hits = hits.to_vec();
        hits.sort_unstable();
        hits.dedup();
        for r in hits {
            if bit(matched, r) {
                continue;
            }
            let rule = &self.rules[r as usize];
            if self.excluded(&rule.exclusions, kind, name, budget)? {
                continue;
            }
            let excluded = match exclusions {
                Some(x) => {
                    budget.charge(Self::EXCLUSION_COST, 0)?;
                    self.suppressed(x, r, kind, path)
                }
                None => None,
            };
            if excluded.is_some_and(|x| !x.everywhere) {
                if bit(suppressed, r) {
                    continue;
                }
                set_bit(suppressed, r);
            } else {
                set_bit(matched, r);
                *generation = generation.wrapping_add(1);
            }
            let detected = explain
                .detected
                .iter()
                .position(|(x, _)| *x == r)
                .map(|i| explain.detected.swap_remove(i).1);
            let match_meta = match fired {
                Some(f)
                    if !explain.off
                        && explain.count < Explain::MAX
                        && budget.work(f.val.len() as u64).is_ok() =>
                {
                    explain.count += 1;
                    Some(Box::new(self.explain(
                        r,
                        kind,
                        name,
                        f,
                        explain.capture,
                        detected.as_deref(),
                        budget,
                    )))
                }
                _ => None,
            };
            out.push(Finding {
                kind: FindingKind::Signature,
                rule: Some(rule.id.clone()),
                family: Some(rule.family.as_str().to_owned()),
                paranoia: Some(rule.paranoia),
                class: None,
                keyword: None,
                score: rule.severity.score(),
                counted: rule.paranoia <= sel.blocking_paranoia,
                location: kind.location(),
                field: field_path(path),
                transforms: rule.transforms.clone(),
                excluded_by: excluded.map(|x| x.label.to_owned()),
                severity: Some(severity_name(rule.severity).to_owned()),
                above_blocking_paranoia: rule.paranoia > sel.blocking_paranoia,
                match_meta,
            });
        }
        Ok(())
    }

    /// Bytes charged for asking the exclusions about one match.
    const EXCLUSION_COST: u64 = 64;

    /// The exclusion that suppresses rule `r` in this field.
    #[cold]
    fn suppressed<'x>(
        &self,
        exclusions: &'x dyn FieldExclusions,
        r: u32,
        kind: TargetKind,
        path: PathKind<'_>,
    ) -> Option<Suppressed<'x>> {
        let rule = &self.rules[r as usize];
        let field = match path {
            PathKind::None => None,
            PathKind::Index(i) => Some(Cow::Owned(i.to_string())),
            PathKind::Name(n) => Some(String::from_utf8_lossy(n)),
        };
        exclusions.suppressed(&FieldHit {
            rule: &rule.id,
            tags: &rule.tags,
            family: rule.family.as_str(),
            location: kind.location(),
            field: field.as_deref(),
        })
    }

    /// Replays a recorded evaluation of `value` (see [`Memo`]).
    #[allow(clippy::too_many_arguments)]
    fn replay(
        &self,
        kind: TargetKind,
        name: &[u8],
        value: &[u8],
        path: PathKind<'_>,
        sel: &RuleSelection,
        exclusions: Option<&dyn FieldExclusions>,
        state: &mut ScanState,
        at: (u32, u32),
        budget: &mut ScanBudget,
        out: &mut Findings,
    ) -> Result<(), EvalError> {
        let ScanState {
            matched,
            suppressed,
            generation,
            chains,
            memo,
            scratch,
            ..
        } = state;
        chains.start();
        let mut hits: Vec<u32> = Vec::new();
        for i in at.0..at.1 {
            match memo.steps[i as usize] {
                Step::Charge(b, c) => budget.charge(b, c)?,
                Step::Detect {
                    gpos,
                    rule,
                    len,
                    known,
                } => {
                    budget.charge(len, 0)?;
                    if let Some(hit) = known {
                        if hit {
                            hits.push(rule);
                        }
                        continue;
                    }
                    let g = &self.targets[kind.index()][gpos as usize];
                    let (st, _) = chains.apply(&self.chains[g.chain as usize], value);
                    if let Op::Detect(d) = &self.rules[rule as usize].op
                        && self
                            .detect_meta(*d, kind, path, chains.value(st, value), budget)?
                            .is_some()
                    {
                        hits.push(rule);
                    }
                }
                Step::Flush => {
                    if !hits.is_empty() {
                        self.report(
                            &hits,
                            kind,
                            name,
                            path,
                            sel,
                            exclusions,
                            matched,
                            suppressed,
                            generation,
                            budget,
                            out,
                            None,
                            &mut scratch.explain,
                        )?;
                        hits.clear();
                    }
                }
            }
        }
        Ok(())
    }

    /// A find-capable regex of a linear `rx` rule, built on first use and cached (bounded).
    #[cold]
    fn explain_regex(&self, r: u32) -> Option<Arc<BoundedRegex>> {
        let src = self.rules[r as usize].rx_source.as_deref()?;
        let mut cache = self.explain_rx.lock().ok()?;
        if let Some(re) = cache.get(&r) {
            return re.clone();
        }
        if cache.len() >= Self::MAX_EXPLAIN_REGEXES {
            cache.clear();
        }
        let syntax = regex_automata::util::syntax::Config::new().utf8(false);
        let re = BoundedRegex::new(&[src], syntax, meta::Config::new())
            .ok()
            .map(Arc::new);
        cache.insert(r, re.clone());
        re
    }

    /// Match metadata of rule `r` that fired on `fired` (contract §15.12.3): the operator, the
    /// rule's own phrase, the libinjection fingerprint or XSS reason, the match position in
    /// the inspected value, which transforms changed the value, and the capture snippet. Parts
    /// that would take longer than the request's time stay out.
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn explain(
        &self,
        r: u32,
        kind: TargetKind,
        name: &[u8],
        fired: Fired<'_>,
        capture: usize,
        detected: Option<&MatchMeta>,
        budget: &mut ScanBudget,
    ) -> MatchMeta {
        use fastwaf_core::{MatchOperator as O, XssMeta};
        let rule = &self.rules[r as usize];
        let val = fired.val;
        let mut variable = kind.as_str().to_owned();
        if matches!(kind, TargetKind::HeadersValues | TargetKind::HeadersNames) && !name.is_empty()
        {
            variable.push(':');
            variable.push_str(&lossy_cut(&name.to_ascii_lowercase(), 64));
        }
        let mut meta = MatchMeta {
            variable,
            value_length: Some(len32(val.len())),
            ..MatchMeta::default()
        };
        let mut span: Option<(usize, usize)> = None;
        match &rule.op {
            Op::Rx(_) => {
                meta.operator = Some(O::Rx);
                span = self
                    .explain_regex(r)
                    .and_then(|re| re.find(val, &|| budget.is_over()).ok()?);
            }
            Op::Backtrack(_) => meta.operator = Some(O::Rx),
            Op::Pm => {
                meta.operator = Some(O::Pm);
                if let Some(pm) = fired.group.and_then(|g| g.pm.as_ref()) {
                    let mut matches = Matches::default();
                    for mat in pm.ac.find_overlapping_iter(val) {
                        let p = mat.pattern().as_usize();
                        if matches.count(pm.pattern_rules[p].len(), budget).is_err() {
                            break;
                        }
                        if pm.pattern_rules[p].contains(&r) {
                            meta.phrase = Some(lossy_cut(&pm.phrases[p], 64));
                            span = Some((mat.start(), mat.len()));
                            break;
                        }
                    }
                }
            }
            Op::Contains(f) => {
                meta.operator = Some(O::Contains);
                meta.phrase = Some(lossy_cut(f.needle(), 64));
                span = f.find(val).map(|at| (at, f.needle().len()));
            }
            Op::BeginsWith(p) => {
                meta.operator = Some(O::BeginsWith);
                span = Some((0, p.len().min(val.len())));
            }
            Op::EndsWith(p) => {
                meta.operator = Some(O::EndsWith);
                let n = p.len().min(val.len());
                span = Some((val.len() - n, n));
            }
            Op::Eq(_) => {
                meta.operator = Some(O::Eq);
                span = Some((0, val.len()));
            }
            Op::Detect(_) if detected.is_some() => {
                meta.operator = Some(O::Detect);
                if let Some(m) = detected {
                    meta.fingerprint.clone_from(&m.fingerprint);
                    meta.xss.clone_from(&m.xss);
                    if let (Some(o), Some(l)) = (m.offset, m.length) {
                        span = Some((o as usize, l as usize));
                    }
                }
            }
            Op::Detect(d) => {
                meta.operator = Some(O::Detect);
                match self.detectors[*d].0.as_str() {
                    "sqli" => {
                        let stop = || budget.is_over();
                        if let Ok(Some(s)) = detect_sqli_span_until(val, &stop) {
                            meta.fingerprint = Some(s.matched.as_str().to_owned());
                            span = Some((s.offset, s.length));
                        }
                    }
                    "xss" => {
                        let stop = || budget.is_over();
                        if let Ok(Some(x)) = detect_xss_reason_until(val, &stop) {
                            meta.xss = Some(XssMeta {
                                context: x.context.as_str().to_owned(),
                                trigger: x.trigger.as_str().to_owned(),
                                entry: x.entry,
                            });
                            span = Some((x.offset, x.length));
                        }
                    }
                    _ => {}
                }
            }
            Op::IpMatch(_) => meta.operator = Some(O::IpMatch),
            Op::LengthGt(_) => meta.operator = Some(O::LengthGt),
            Op::AllOf(_) => meta.operator = Some(O::AllOf),
        }
        let mut changed = 0u32;
        let mut cur: Vec<u8> = fired.raw.to_vec();
        let mut next: Vec<u8> = Vec::new();
        for (i, t) in rule.transforms.iter().enumerate().take(32) {
            if budget.work(cur.len() as u64).is_err() {
                break;
            }
            if let Some(t) = crate::transform::Transform::from_name(t)
                && t.apply(&cur, &mut next)
            {
                changed |= 1 << i;
                std::mem::swap(&mut cur, &mut next);
            }
        }
        meta.transforms_changed = changed;
        meta.from_transformed = changed != 0 || fired.val != fired.raw;
        if let Some((at, len)) = span {
            meta.offset = Some(len32(at));
            meta.length = Some(len32(len));
            let never = matches!(kind, TargetKind::CookiesValues | TargetKind::CookiesNames)
                || (matches!(kind, TargetKind::HeadersValues)
                    && NEVER_CAPTURE_HEADERS
                        .iter()
                        .any(|h| name.eq_ignore_ascii_case(h)));
            if capture > 0 && !never {
                meta.snippet = Some(Box::new(fastwaf_core::Snippet::cut(
                    val,
                    at,
                    len,
                    capture,
                    meta.from_transformed,
                )));
            }
        }
        meta
    }

    /// Runs detector `d` on `v`: `None` without a hit, else the match metadata the detector
    /// gave with its finding (fingerprint, XSS reason, position), when it gave any. A detector
    /// that ends early because the time is over gives the budget error.
    fn detect_meta(
        &self,
        d: usize,
        kind: TargetKind,
        path: PathKind<'_>,
        v: &[u8],
        budget: &mut ScanBudget,
    ) -> Result<Option<Option<Box<MatchMeta>>>, EvalError> {
        let name = match path {
            PathKind::Name(n) => String::from_utf8_lossy(n),
            PathKind::Index(i) => Cow::Owned(i.to_string()),
            PathKind::None => Cow::Borrowed(""),
        };
        let field = FieldRef {
            location: kind.location(),
            name: &name,
            value: v,
        };
        let mut tmp = Findings::new();
        let detector = &self.detectors[d].1;
        if !detector.inspect_field_until(&field, &|| budget.is_over(), &mut tmp) {
            return Err(budget.over());
        }
        if detector.value_only() {
            budget.work(v.len() as u64)?;
        } else {
            budget.check_time()?;
        }
        Ok(tmp.into_vec().into_iter().next().map(|f| f.match_meta))
    }

    fn selector_matches(
        &self,
        si: u32,
        name: &[u8],
        budget: &mut ScanBudget,
    ) -> Result<bool, EvalError> {
        self.selectors[si as usize].matches(name, budget)
    }

    fn excluded(
        &self,
        exclusions: &[(TargetKind, u32)],
        kind: TargetKind,
        name: &[u8],
        budget: &mut ScanBudget,
    ) -> Result<bool, EvalError> {
        for (k, si) in exclusions {
            if *k == kind && self.selector_matches(*si, name, budget)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_group(
        &self,
        m: &GroupMatcher,
        counts: MatcherLive,
        kind: TargetKind,
        v: &[u8],
        mut bytes: ValueBytes<'_>,
        merged_hits: Option<MergedHits<'_>>,
        path: PathKind<'_>,
        sel: &RuleSelection,
        matched: &[u64],
        scratch: &mut Scratch,
        budget: &mut ScanBudget,
    ) -> Result<(), EvalError> {
        let live = |r: u32| sel.is_active(r) && !bit(matched, r);
        let len = v.len() as u64;

        if let Some(pm) = &m.pm {
            let mut remaining = counts.pm as usize;
            if remaining > 0
                && let Some(mh) = &merged_hits
            {
                budget.charge(len, 0)?;
                for &slot in mh.pm {
                    let r = pm.rules[(slot - mh.mid) as usize];
                    if live(r) {
                        scratch.hits.push(r);
                    }
                }
            } else if remaining > 0 {
                budget.charge(len, 0)?;
                #[cfg(feature = "profile")]
                let start = Instant::now();
                let mut matches = Matches::default();
                for mat in pm.ac.find_overlapping_iter(v) {
                    let rules = &pm.pattern_rules[mat.pattern().as_usize()];
                    matches.count(rules.len(), budget)?;
                    for &r in rules {
                        if live(r) && !scratch.hits.contains(&r) {
                            scratch.hits.push(r);
                            remaining -= 1;
                        }
                    }
                    if remaining == 0 {
                        break;
                    }
                }
                #[cfg(feature = "profile")]
                crate::profile::record("ac pm", 0, || "ac pm".to_owned(), start.elapsed());
            }
        }

        if let Some(set) = &m.set
            && counts.set
            && let Some(patset) = scratch.patset.as_mut()
        {
            patset.clear();
            timed!(
                "set",
                0,
                "regex set".to_owned(),
                budget.regex_set(&set.re, v, patset)
            )?;
            for pid in patset.iter() {
                let r = set.rules[pid.as_usize()];
                if live(r) {
                    scratch.hits.push(r);
                }
            }
        }

        if let Some(pf) = &m.prefilter
            && let mut remaining = counts.prefilter as usize
            && remaining > 0
        {
            budget.charge(len, 0)?;
            #[cfg(feature = "profile")]
            let start = Instant::now();
            let Scratch { cand, locals, .. } = &mut *scratch;
            locals.clear();
            let mut over = Ok(());
            let mut mark = |local: u32, remaining: &mut usize| {
                let c = &mut cand[local as usize];
                if !*c {
                    *c = true;
                    locals.push(local);
                    if live(pf.rules[local as usize]) {
                        *remaining -= 1;
                    }
                }
            };
            pf.always.iter().for_each(|&l| mark(l, &mut remaining));
            if remaining > 0 && pf.byte_mask != [0; 4] {
                let present = &bytes.full(v).0;
                'words: for (w, (&p, &m)) in present.iter().zip(&pf.byte_mask).enumerate() {
                    let mut bits = p & m;
                    while bits != 0 {
                        let b = w * 64 + bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        for &l in &pf.byte_lists[usize::from(pf.byte_slot[b])] {
                            mark(l, &mut remaining);
                        }
                        if remaining == 0 {
                            break 'words;
                        }
                    }
                }
            }
            if let Some(mh) = &merged_hits {
                for &slot in mh.prefilter {
                    mark(slot - mh.lo, &mut remaining);
                }
            } else if let Some(ac) = &pf.ac
                && remaining > 0
            {
                let mut matches = Matches::default();
                for mat in ac.find_overlapping_iter(v) {
                    let rules = &pf.pattern_locals[mat.pattern().as_usize()];
                    over = matches.count(rules.len(), budget);
                    if over.is_err() {
                        break;
                    }
                    rules.iter().for_each(|&l| mark(l, &mut remaining));
                    if remaining == 0 {
                        break;
                    }
                }
            }
            for &local in locals.iter() {
                cand[local as usize] = false;
            }
            over?;
            locals.sort_unstable();
            #[cfg(feature = "profile")]
            crate::profile::record(
                "ac prefilter",
                0,
                || "ac prefilter".to_owned(),
                start.elapsed(),
            );
            for i in 0..scratch.locals.len() {
                let local = scratch.locals[i] as usize;
                let r = pf.rules[local];
                if !live(r) {
                    continue;
                }
                let rule = &self.rules[r as usize];
                let clauses = &pf.clauses[local];
                if !clauses.is_empty() && !bytes.full(v).meets(clauses) {
                    continue;
                }
                let hit = timed!("rule", r as usize, format!("prefiltered {}", rule.id), {
                    match &rule.op {
                        Op::Rx(Some(re)) => budget.regex(re, v)?,
                        Op::AllOf(m) => m.is_match(v, budget)?,
                        _ => false,
                    }
                });
                if hit {
                    scratch.hits.push(r);
                }
            }
        }

        for &r in &m.direct {
            if !live(r) {
                continue;
            }
            let rule = &self.rules[r as usize];
            #[cfg(feature = "profile")]
            let start = Instant::now();
            let hit = match &rule.op {
                Op::Contains(f) => {
                    budget.charge(len, 0)?;
                    f.find(v).is_some()
                }
                Op::BeginsWith(p) => {
                    budget.charge(p.len().min(v.len()) as u64, 0)?;
                    v.starts_with(p)
                }
                Op::EndsWith(p) => {
                    budget.charge(p.len().min(v.len()) as u64, 0)?;
                    v.ends_with(p)
                }
                Op::Eq(p) => {
                    budget.charge(p.len().min(v.len()) as u64, 0)?;
                    v == p.as_slice()
                }
                Op::LengthGt(n) => (v.len() as u64) > *n,
                Op::IpMatch(nets) => {
                    budget.charge(len.min(64), 0)?;
                    ip_match(v, nets)
                }
                Op::Detect(d) => {
                    let rec = &mut scratch.rec;
                    if rec.on {
                        rec.sync(budget);
                        rec.steps.push(Step::Detect {
                            gpos: rec.gpos,
                            rule: r,
                            len,
                            known: None,
                        });
                        rec.group_detects = true;
                    }
                    budget.charge(len, 0)?;
                    let found = self.detect_meta(*d, kind, path, v, budget)?;
                    let hit = found.is_some();
                    if let Some(Some(m)) = found
                        && !scratch.explain.off
                    {
                        scratch.explain.detected.push((r, m));
                    }
                    if rec.on {
                        rec.mark = (budget.bytes_scanned(), budget.regex_calls());
                        if self.detectors[*d].1.value_only()
                            && let Some(Step::Detect { known, .. }) = rec.steps.last_mut()
                        {
                            *known = Some(hit);
                        }
                    }
                    hit
                }
                Op::Backtrack(re) => {
                    budget.charge(len, 1)?;
                    budget.work(len)?;
                    match re.is_match(v, &|| budget.is_over()) {
                        BacktrackOutcome::Match => true,
                        BacktrackOutcome::NoMatch => false,
                        BacktrackOutcome::OutOfTime => {
                            scratch.ended_by = Some(rule.id.clone());
                            return Err(budget.over());
                        }
                        BacktrackOutcome::LimitExceeded => {
                            if !scratch.limited.contains(&rule.id) {
                                scratch.limited.push(rule.id.clone());
                            }
                            false
                        }
                    }
                }
                Op::AllOf(m) => m.is_match(v, budget)?,
                Op::Rx(_) | Op::Pm => false,
            };
            #[cfg(feature = "profile")]
            crate::profile::record(
                "rule",
                r as usize,
                || match &rule.op {
                    Op::Detect(d) => format!("detect {}", self.detectors[*d].0),
                    _ => format!("direct {}", rule.id),
                },
                start.elapsed(),
            );
            if hit {
                scratch.hits.push(r);
            }
        }
        Ok(())
    }
}

impl AllOfMatcher {
    /// True when every element holds on `v`. Elements run in rule order and stop at the first
    /// that fails; each `rx` element is charged as one regex call over `v`, each `pm` element as
    /// a scan of `v`.
    pub(crate) fn is_match(&self, v: &[u8], budget: &mut ScanBudget) -> Result<bool, EvalError> {
        let len = v.len() as u64;
        for part in &self.parts {
            let found = match &part.matcher {
                PartMatcher::Rx(re) => budget.regex(re, v)?,
                PartMatcher::Pm(ac) => {
                    budget.charge(len, 0)?;
                    ac.is_match(v)
                }
            };
            if found == part.negated {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// The base id `X` of a split rule id `X.full` (CRS `multiMatch` rules split by the
/// transpiler), or `None` for other ids.
pub fn split_base(id: &str) -> Option<&str> {
    id.strip_suffix(".full").filter(|b| !b.is_empty())
}

fn pairs_of<'a>(kind: TargetKind, f: &RequestFields<'a>) -> &'a [Pair<'a>] {
    match kind {
        TargetKind::QueryNames | TargetKind::QueryValues => f.query,
        TargetKind::HeadersNames | TargetKind::HeadersValues => f.headers,
        TargetKind::CookiesNames | TargetKind::CookiesValues => f.cookies,
        TargetKind::BodyNames => f.body_names,
        TargetKind::BodyFreeText => f.body_free_text,
        TargetKind::MultipartFilenames => f.multipart_filenames,
        TargetKind::MultipartPartHeaders => f.multipart_part_headers,
        _ => &[],
    }
}

fn field_path(path: PathKind<'_>) -> Option<String> {
    match path {
        PathKind::None => None,
        PathKind::Index(i) => Some(i.to_string()),
        PathKind::Name(n) => {
            let n = &n[..n.len().min(MAX_FIELD_PATH_BYTES)];
            Some(String::from_utf8_lossy(n).into_owned())
        }
    }
}

fn ip_match(v: &[u8], nets: &[ipnet::IpNet]) -> bool {
    let Ok(s) = std::str::from_utf8(v) else {
        return false;
    };
    let s = s.trim_matches(|c: char| c.is_ascii_whitespace());
    let Ok(ip) = s.parse::<IpAddr>() else {
        return false;
    };
    let mapped = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4),
        IpAddr::V4(_) => None,
    };
    nets.iter()
        .any(|n| n.contains(&ip) || mapped.is_some_and(|m| n.contains(&m)))
}

#[cfg(test)]
mod signature_switch_tests {
    use super::*;

    #[test]
    fn disabled_signatures_disable_every_family() {
        let mut sig = SignatureIr::with_rule_set(fastwaf_core::Digest::sha256(b"rules"));
        sig.families.insert(Family::Php, false);
        let on = RuleFilter::from_signature_ir(&sig);
        assert_eq!(on.disabled_families.len(), 1);
        sig.enabled = false;
        let off = RuleFilter::from_signature_ir(&sig);
        assert_eq!(off.disabled_families.len(), Family::ALL.len());
    }
}

#[cfg(test)]
mod equivalence_tests {
    use super::*;

    type Seen = Vec<(String, String, Option<String>, String)>;

    /// Findings (rule, location, field path, transforms) in order, and the budget charged.
    fn run(set: &CompiledRuleSet, fields: &RequestFields<'_>) -> (Seen, (u64, u64)) {
        let sel = set.select(&RuleFilter::paranoia(4, 4));
        let mut out = Findings::new();
        let mut budget = ScanBudget::unlimited();
        set.evaluate(&sel, fields, &mut ScanState::new(), &mut budget, &mut out)
            .expect("evaluate");
        let seen = out
            .iter()
            .map(|f| {
                (
                    f.rule.clone().unwrap_or_default(),
                    format!("{:?}", f.location),
                    f.field.clone(),
                    f.transforms.join(","),
                )
            })
            .collect();
        (seen, (budget.bytes_scanned(), budget.regex_calls()))
    }

    fn crs(prefilter: bool) -> CompiledRuleSet {
        let rs = crate::crs::load_crs_v4_31_0().expect("crs").rule_set;
        let mut limits = crate::crs::crs_v4_31_0_compile_limits();
        limits.prefilter = prefilter;
        CompiledRuleSet::compile(&rs, &crate::builtin_detectors(), &limits)
            .expect("compile")
            .rule_set
    }

    /// The libinjection sample corpus (attacks and false positives) and command-injection
    /// strings built from command names, shell metacharacters and evasion bytes.
    fn corpus(step: usize) -> Vec<Vec<u8>> {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../fastwaf-libinjection/tests/data/samples"
        );
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .expect("samples")
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "txt"))
            .collect();
        files.sort();
        let mut lines: Vec<Vec<u8>> = Vec::new();
        for f in files {
            let raw = std::fs::read(&f).expect("read");
            lines.extend(
                raw.split(|&b| b == b'\n')
                    .filter(|l| !l.is_empty())
                    .step_by(step)
                    .map(<[u8]>::to_vec),
            );
        }
        let tokens: [&[u8]; 40] = [
            b"cat",
            b"ls",
            b"id",
            b"wget",
            b"curl",
            b"bash",
            b"nc",
            b"python",
            b"time",
            b"env",
            b"/etc/passwd",
            b"busybox",
            b"nohup",
            b"c'a't",
            b"w'h'o'a'm'i",
            b"e\\c\\h\\o",
            b"$(",
            b"`",
            b";",
            b"|",
            b"&&",
            b"'",
            b"\"",
            b"\\",
            b"$IFS",
            b"{",
            b")",
            b"--",
            b" ",
            b",",
            b"\t",
            b"TIME",
            b"Env",
            b"SeLeCt",
            b"union",
            b"sleep(5)",
            b"<script>",
            b"%20",
            b"&#x3c;",
            b"+",
        ];
        let mut seed: u32 = 0x2545_f491;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as usize
        };
        for _ in 0..3000 / step {
            let n = 1 + next() % 7;
            lines.push(
                (0..n)
                    .flat_map(|_| tokens[next() % tokens.len()].to_vec())
                    .collect(),
            );
        }
        lines
    }

    /// Requests of four corpus lines: each line in the query, headers, cookies and path, and
    /// in the body twice, between repeated benign values, so that repeated values are
    /// evaluated before and after rules fire.
    fn requests(lines: &[Vec<u8>], mut check: impl FnMut(&RequestFields<'_>, &[Vec<u8>])) {
        const BENIGN: &[u8] = b"item 12 order delivery";
        let names: [&[u8]; 4] = [b"a", b"user-agent", b"referer", b"b"];
        for chunk in lines.chunks(4) {
            let pairs: Vec<Pair<'_>> = chunk
                .iter()
                .enumerate()
                .map(|(i, l)| Pair::new(names[i], l))
                .collect();
            let mut body: Vec<Pair<'_>> = Vec::new();
            for (i, l) in chunk.iter().enumerate() {
                body.extend([
                    Pair::new(b"/x", BENIGN),
                    Pair::new(names[i], l),
                    Pair::new(b"/y", BENIGN),
                ]);
            }
            for (i, l) in chunk.iter().enumerate().rev() {
                body.extend([Pair::new(names[i], l), Pair::new(b"/z", BENIGN)]);
            }
            let segs: Vec<&[u8]> = chunk.iter().map(Vec::as_slice).collect();
            let fields = RequestFields {
                path_raw: segs.first().copied(),
                path_segments: &segs,
                query: &pairs,
                headers: &pairs,
                cookies: &pairs,
                body_free_text: &body,
                body_names: &body,
                query_raw: segs.get(1).copied(),
                ..RequestFields::default()
            };
            check(&fields, chunk);
        }
    }

    /// Optimised evaluation gives the findings of a reference evaluation for the embedded CRS
    /// at paranoia 4: the reference is compiled without prefilters (every `rx` rule runs
    /// through its group's `RegexSet`: no extracted literals, byte clauses or merged scans)
    /// and evaluates without the repeated-value memo.
    #[test]
    fn optimised_evaluation_equals_reference_on_crs() {
        let fast = crs(true);
        let mut reference = crs(false);
        reference.memo_kinds.iter_mut().for_each(|m| *m = false);
        assert!(fast.merged.iter().filter(|m| m.is_some()).count() >= 3);
        let lines = corpus(if cfg!(debug_assertions) { 11 } else { 1 });
        let (mut compared, mut with_findings) = (0, 0);
        requests(&lines, |fields, chunk| {
            let want = run(&reference, fields).0;
            assert_eq!(run(&fast, fields).0, want, "{chunk:?}");
            compared += 1;
            with_findings += usize::from(!want.is_empty());
        });
        assert!(
            with_findings * 2 > compared,
            "{with_findings} of {compared}"
        );
    }

    /// The repeated-value memo and the merged scans change neither findings nor the budget
    /// charged.
    #[test]
    fn memo_and_merged_scans_keep_findings_and_charges() {
        let fast = crs(true);
        let mut plain = crs(true);
        plain.memo_kinds.iter_mut().for_each(|m| *m = false);
        plain.merged.iter_mut().for_each(|m| *m = None);
        let mut no_memo = crs(true);
        no_memo.memo_kinds.iter_mut().for_each(|m| *m = false);
        let lines = corpus(if cfg!(debug_assertions) { 7 } else { 1 });
        requests(&lines, |fields, chunk| {
            let (want, want_charged) = run(&no_memo, fields);
            let (got, charged) = run(&fast, fields);
            assert_eq!(got, want, "{chunk:?}");
            assert_eq!(charged, want_charged, "{chunk:?}");
            assert_eq!(run(&plain, fields), (want, want_charged), "{chunk:?}");
        });
    }

    #[test]
    fn byte_lookups_match_one_byte_automaton() {
        let long_tail: Vec<u8> = b"-".repeat(300).into_iter().chain(*b"Qz\xe9").collect();
        let values: [&[u8]; 7] = [
            b"",
            b"abc",
            b"ABC xyz",
            b"\x00\xff\xa0",
            b"Zz9-",
            b"\xc3\xa9",
            &long_tail,
        ];
        for v in values {
            let mut cache = None;
            for b in 0..=255u8 {
                let ac = aho_corasick::AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .build([[b]])
                    .unwrap();
                let want = ac.is_match(v);
                assert_eq!(ByteSet::of(v).has_ascii_ci(b), want, "{v:?} {b:#04x}");
                let mut bytes = ValueBytes { set: &mut cache };
                assert_eq!(bytes.full(v).has_ascii_ci(b), want, "{v:?} {b:#04x}");
            }
        }
    }
}
