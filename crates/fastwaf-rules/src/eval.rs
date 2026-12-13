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
//! number of rules. Each (field, transform chain) pair is transformed once per call (a leading
//! transform already seen to leave the field unchanged is not run again, but still charged),
//! and every transform read, scan and regex call is charged to the budget.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Instant;

use fastwaf_core::{FieldRef, Finding, FindingKind, Findings, InspectError, Reason};
use fastwaf_ir::{Family, SignatureIr};
use regex_automata::{Input, PatternSet};

use crate::backtrack::BacktrackOutcome;
use crate::compile::{
    AllOfMatcher, CompiledRuleSet, GroupMatcher, MergedPrefilter, Op, PartMatcher,
};
use crate::target::TargetKind;
use crate::timed;
use crate::transform::{TransformBuffers, Unchanged, apply_chain_memo};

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
    /// The request budget (bytes scanned, regex calls or deadline) is exhausted.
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

/// Per-request matching budget: bytes read by transforms and scanned by matchers, regex calls,
/// and an optional deadline (checked every 16 charges). Share one budget between steps 5 and 7
/// (and the virtual patch step) so the limit is per request.
#[derive(Clone, Debug)]
pub struct ScanBudget {
    max_bytes: u64,
    max_regex_calls: u64,
    bytes: u64,
    regex_calls: u64,
    deadline: Option<Instant>,
    ticks: u32,
    exhausted: bool,
}

impl ScanBudget {
    /// Bytes allowed per millisecond of `timeouts.requestCpuBudget`.
    pub const BYTES_PER_MS: u64 = 4 * 1024 * 1024;
    /// Regex calls allowed per millisecond of `timeouts.requestCpuBudget`.
    pub const REGEX_CALLS_PER_MS: u64 = 20_000;

    /// A budget with explicit limits and no deadline.
    pub fn new(max_bytes: u64, max_regex_calls: u64) -> Self {
        ScanBudget {
            max_bytes,
            max_regex_calls,
            bytes: 0,
            regex_calls: 0,
            deadline: None,
            ticks: 0,
            exhausted: false,
        }
    }

    /// No limits (tests and offline tools).
    pub fn unlimited() -> Self {
        Self::new(u64::MAX, u64::MAX)
    }

    /// Limits derived from `timeouts.requestCpuBudget` in milliseconds via
    /// [`Self::BYTES_PER_MS`] and [`Self::REGEX_CALLS_PER_MS`]. Add
    /// [`Self::with_deadline`] for a wall-clock bound as well.
    pub fn from_cpu_budget_ms(ms: u64) -> Self {
        Self::new(
            ms.saturating_mul(Self::BYTES_PER_MS),
            ms.saturating_mul(Self::REGEX_CALLS_PER_MS),
        )
    }

    /// Adds a deadline.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// Charges work. Returns [`EvalError::BudgetExceeded`] once any limit is passed; after that
    /// every charge fails.
    pub fn charge(&mut self, bytes: u64, regex_calls: u64) -> Result<(), EvalError> {
        if self.exhausted {
            return Err(EvalError::BudgetExceeded);
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.regex_calls = self.regex_calls.saturating_add(regex_calls);
        if self.bytes > self.max_bytes || self.regex_calls > self.max_regex_calls {
            self.exhausted = true;
            return Err(EvalError::BudgetExceeded);
        }
        if let Some(d) = self.deadline {
            self.ticks = self.ticks.wrapping_add(1);
            if self.ticks.is_multiple_of(16) && Instant::now() >= d {
                self.exhausted = true;
                return Err(EvalError::BudgetExceeded);
            }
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
    bufs: TransformBuffers,
    scratch: Scratch,
    merged: MergedScan,
}

/// Candidates of one merged prefilter scan of a field value: sorted, distinct slots.
#[derive(Debug, Default)]
struct MergedScan {
    seen: Vec<bool>,
    hits: Vec<u32>,
}

impl MergedScan {
    fn scan(&mut self, mp: &MergedPrefilter, v: &[u8]) {
        let total = mp.offsets.last().copied().unwrap_or(0) as usize;
        if self.seen.len() < total {
            self.seen.resize(total, false);
        }
        self.hits.clear();
        for mat in mp.ac.find_overlapping_iter(v) {
            for &slot in &mp.pattern_slots[mat.pattern().as_usize()] {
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
}

impl ScanState {
    /// Fresh state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Forgets which rules fired and which hit their backtrack limit (keeps buffers), for the
    /// next request.
    pub fn reset(&mut self) {
        self.owner = 0;
        self.matched.clear();
        self.scratch.limited.clear();
    }

    /// Ids of the `engine: backtrack` rules that hit their backtrack limit on at least one field
    /// since the state was created or reset, in first-hit order, each once. Such a rule counted
    /// as not matching that field; the request was not failed for it.
    pub fn backtrack_limited(&self) -> &[String] {
        &self.scratch.limited
    }

    fn prepare(&mut self, set: &CompiledRuleSet) {
        if self.owner != set.id {
            self.owner = set.id;
            self.matched.clear();
            self.matched.resize(set.rules.len().div_ceil(64), 0);
            self.scratch.patset = (set.max_set_len > 0).then(|| PatternSet::new(set.max_set_len));
            self.scratch.cand.clear();
            self.scratch.cand.resize(set.max_prefiltered, false);
            self.scratch.limited.clear();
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

    fn has(&self, b: u8) -> bool {
        (self.0[usize::from(b >> 6)] >> (b & 63)) & 1 != 0
    }

    /// True if the one-byte literal `b` occurs the way the ASCII case-insensitive prefilter
    /// automaton would find it: `b` itself or, for an ASCII letter, its other case.
    fn has_ascii_ci(&self, b: u8) -> bool {
        self.has(b) || (b.is_ascii_alphabetic() && self.has(b ^ 0x20))
    }
}

/// Single-byte literal lookups in the value a group scans. Short values use their byte set,
/// computed on first use and shared by every group that scans the same value (the raw field
/// value, or the current chain output); longer values are searched per literal, which stops at
/// the first occurrence instead of reading the whole value once per chain output.
struct ValueBytes<'s> {
    set: &'s mut Option<ByteSet>,
}

impl ValueBytes<'_> {
    /// Values up to this many bytes are looked up in their byte set.
    const MAX_SET_LEN: usize = 256;

    /// True if the one-byte literal `b` occurs in `v` (see [`ByteSet::has_ascii_ci`]).
    fn has_ascii_ci(&mut self, v: &[u8], b: u8) -> bool {
        if v.len() <= Self::MAX_SET_LEN {
            self.set
                .get_or_insert_with(|| ByteSet::of(v))
                .has_ascii_ci(b)
        } else if b.is_ascii_alphabetic() {
            memchr::memchr2(b.to_ascii_lowercase(), b.to_ascii_uppercase(), v).is_some()
        } else {
            memchr::memchr(b, v).is_some()
        }
    }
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
        if selection.owner != self.id {
            return Ok(());
        }
        state.prepare(self);
        for kind in TargetKind::ALL {
            if self.targets[kind.index()].is_empty() {
                continue;
            }
            match kind {
                TargetKind::Method => {
                    self.scalar(kind, fields.method, selection, state, budget, out)?
                }
                TargetKind::PathRaw => {
                    self.scalar(kind, fields.path_raw, selection, state, budget, out)?
                }
                TargetKind::PathNormalized => {
                    self.scalar(kind, fields.path_normalized, selection, state, budget, out)?
                }
                TargetKind::BodyRaw => {
                    self.scalar(kind, fields.body_raw, selection, state, budget, out)?
                }
                TargetKind::ClientIp => {
                    self.scalar(kind, fields.client_ip, selection, state, budget, out)?
                }
                TargetKind::QueryRaw => {
                    self.scalar(kind, fields.query_raw, selection, state, budget, out)?
                }
                TargetKind::UriRaw => {
                    self.scalar(kind, fields.uri_raw, selection, state, budget, out)?
                }
                TargetKind::PathSegments => {
                    for (i, seg) in fields.path_segments.iter().enumerate() {
                        self.field(
                            kind,
                            b"",
                            seg,
                            PathKind::Index(i),
                            selection,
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

    fn scalar(
        &self,
        kind: TargetKind,
        value: Option<&[u8]>,
        sel: &RuleSelection,
        state: &mut ScanState,
        budget: &mut ScanBudget,
        out: &mut Findings,
    ) -> Result<(), EvalError> {
        match value {
            Some(v) => self.field(kind, b"", v, PathKind::None, sel, state, budget, out),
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
        state: &mut ScanState,
        budget: &mut ScanBudget,
        out: &mut Findings,
    ) -> Result<(), EvalError> {
        let ScanState {
            matched,
            bufs,
            scratch,
            merged,
            ..
        } = state;
        let merged_prefilter = self.merged[kind.index()]
            .as_ref()
            .filter(|_| value.len() <= MergedPrefilter::MAX_VALUE_LEN);
        let mut merged_ready = false;
        let mut cur_chain = u32::MAX;
        let mut val: &[u8] = value;
        let mut unchanged = Unchanged::new();
        let mut val_is_raw = true;
        let mut raw_bytes: Option<ByteSet> = None;
        let mut out_bytes: Option<ByteSet> = None;
        for (gpos, g) in self.targets[kind.index()].iter().enumerate() {
            let m = &self.matchers[g.matcher as usize];
            if !m
                .members
                .iter()
                .any(|r| sel.is_active(*r) && !bit(matched, *r))
            {
                continue;
            }
            if let Some(si) = g.selector
                && !self.selector_matches(si, name, budget)?
            {
                continue;
            }
            if g.chain != cur_chain {
                let (v, read) = timed!(
                    "chain",
                    g.chain as usize,
                    format!("transform chain {}", g.chain),
                    apply_chain_memo(&self.chains[g.chain as usize], value, bufs, &mut unchanged)
                );
                budget.charge(read, 0)?;
                val_is_raw = std::ptr::eq(v, value);
                val = v;
                out_bytes = None;
                cur_chain = g.chain;
            }
            scratch.hits.clear();
            let bytes = ValueBytes {
                set: if val_is_raw {
                    &mut raw_bytes
                } else {
                    &mut out_bytes
                },
            };
            let merged_hits = match (merged_prefilter, &m.prefilter) {
                (Some(mp), Some(pf)) if val_is_raw && pf.ac.is_some() => {
                    if !merged_ready {
                        merged.scan(mp, value);
                        merged_ready = true;
                    }
                    let (lo, hi) = (mp.offsets[gpos], mp.offsets[gpos + 1]);
                    Some((merged.range(lo, hi), lo))
                }
                _ => None,
            };
            timed!(
                "group",
                0,
                "group (all)".to_owned(),
                self.eval_group(
                    m,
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
            scratch.hits.sort_unstable();
            scratch.hits.dedup();
            for &r in &scratch.hits {
                if bit(matched, r) {
                    continue;
                }
                let rule = &self.rules[r as usize];
                if self.excluded(&rule.exclusions, kind, name, budget)? {
                    continue;
                }
                set_bit(matched, r);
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
                    excluded_by: None,
                });
            }
        }
        Ok(())
    }

    fn selector_matches(
        &self,
        si: u32,
        name: &[u8],
        budget: &mut ScanBudget,
    ) -> Result<bool, EvalError> {
        let s = &self.selectors[si as usize];
        let (bytes, calls) = s.cost(name);
        budget.charge(bytes, calls)?;
        Ok(s.matches(name))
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
        kind: TargetKind,
        v: &[u8],
        mut bytes: ValueBytes<'_>,
        merged_hits: Option<(&[u32], u32)>,
        path: PathKind<'_>,
        sel: &RuleSelection,
        matched: &[u64],
        scratch: &mut Scratch,
        budget: &mut ScanBudget,
    ) -> Result<(), EvalError> {
        let live = |r: u32| sel.is_active(r) && !bit(matched, r);
        let len = v.len() as u64;

        if let Some(pm) = &m.pm {
            let mut remaining = pm.rules.iter().filter(|r| live(**r)).count();
            if remaining > 0 {
                budget.charge(len, 0)?;
                #[cfg(feature = "profile")]
                let start = Instant::now();
                for mat in pm.ac.find_overlapping_iter(v) {
                    for &r in &pm.pattern_rules[mat.pattern().as_usize()] {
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
            && set.rules.iter().any(|r| live(*r))
            && let Some(patset) = scratch.patset.as_mut()
        {
            budget.charge(len, 1)?;
            patset.clear();
            timed!(
                "set",
                0,
                "regex set".to_owned(),
                set.re.which_overlapping_matches(&Input::new(v), patset)
            );
            for pid in patset.iter() {
                let r = set.rules[pid.as_usize()];
                if live(r) {
                    scratch.hits.push(r);
                }
            }
        }

        if let Some(pf) = &m.prefilter
            && let mut remaining = pf.rules.iter().filter(|r| live(**r)).count()
            && remaining > 0
        {
            budget.charge(len, 0)?;
            #[cfg(feature = "profile")]
            let start = Instant::now();
            let Scratch { cand, locals, .. } = &mut *scratch;
            locals.clear();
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
            for (b, ls) in &pf.bytes {
                if remaining == 0 {
                    break;
                }
                if bytes.has_ascii_ci(v, *b) {
                    ls.iter().for_each(|&l| mark(l, &mut remaining));
                }
            }
            if let Some((hits, offset)) = merged_hits {
                for &slot in hits {
                    mark(slot - offset, &mut remaining);
                }
            } else if let Some(ac) = &pf.ac
                && remaining > 0
            {
                for mat in ac.find_overlapping_iter(v) {
                    pf.pattern_locals[mat.pattern().as_usize()]
                        .iter()
                        .for_each(|&l| mark(l, &mut remaining));
                    if remaining == 0 {
                        break;
                    }
                }
            }
            for &local in locals.iter() {
                cand[local as usize] = false;
            }
            locals.sort_unstable();
            #[cfg(feature = "profile")]
            crate::profile::record(
                "ac prefilter",
                0,
                || "ac prefilter".to_owned(),
                start.elapsed(),
            );
            for i in 0..scratch.locals.len() {
                let r = pf.rules[scratch.locals[i] as usize];
                if !live(r) {
                    continue;
                }
                let rule = &self.rules[r as usize];
                let hit = timed!("rule", r as usize, format!("prefiltered {}", rule.id), {
                    match &rule.op {
                        Op::Rx(Some(re)) => {
                            budget.charge(len, 1)?;
                            re.is_match(Input::new(v))
                        }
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
                    budget.charge(len, 0)?;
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
                    self.detectors[*d].1.inspect_field(&field, &mut tmp);
                    !tmp.is_empty()
                }
                Op::Backtrack(re) => {
                    budget.charge(len, 1)?;
                    match re.is_match(v) {
                        BacktrackOutcome::Match => true,
                        BacktrackOutcome::NoMatch => false,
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
                PartMatcher::Rx(re) => {
                    budget.charge(len, 1)?;
                    re.is_match(Input::new(v))
                }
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
mod merged_prefilter_tests {
    use super::*;

    fn run(set: &CompiledRuleSet, fields: &RequestFields<'_>) -> Vec<(String, Option<String>)> {
        let sel = set.select(&RuleFilter::paranoia(4, 4));
        let mut out = Findings::new();
        set.evaluate(
            &sel,
            fields,
            &mut ScanState::new(),
            &mut ScanBudget::unlimited(),
            &mut out,
        )
        .expect("evaluate");
        out.iter()
            .map(|f| (f.rule.clone().unwrap_or_default(), f.field.clone()))
            .collect()
    }

    /// The merged prefilter scan and the per-group automata give the same findings for the
    /// embedded CRS rule set at paranoia 4 on the libinjection sample corpus (attacks and
    /// false positives), each line used as a query value, a header value and a body field.
    #[test]
    fn merged_scan_equals_per_group_scans_on_crs() {
        let rs = crate::crs::load_crs_v4_31_0().expect("crs").rule_set;
        let limits = crate::crs::crs_v4_31_0_compile_limits();
        let merged = CompiledRuleSet::compile(&rs, &crate::builtin_detectors(), &limits)
            .expect("compile")
            .rule_set;
        let mut plain = CompiledRuleSet::compile(&rs, &crate::builtin_detectors(), &limits)
            .expect("compile")
            .rule_set;
        assert!(merged.merged.iter().filter(|m| m.is_some()).count() >= 3);
        plain.merged.iter_mut().for_each(|m| *m = None);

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
        let step = if cfg!(debug_assertions) { 7 } else { 1 };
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
        assert!(lines.len() > 5000 / step);
        let (mut compared, mut with_findings) = (0, 0);
        for chunk in lines.chunks(4) {
            let pairs: Vec<Pair<'_>> = chunk
                .iter()
                .enumerate()
                .map(|(i, l)| Pair::new([&b"a"[..], b"user-agent", b"referer", b"b"][i], l))
                .collect();
            let fields = RequestFields {
                query: &pairs,
                headers: &pairs,
                cookies: &pairs,
                body_free_text: &pairs,
                body_names: &pairs,
                ..RequestFields::default()
            };
            let want = run(&plain, &fields);
            assert_eq!(run(&merged, &fields), want, "{chunk:?}");
            compared += 1;
            with_findings += usize::from(!want.is_empty());
        }
        assert!(
            with_findings * 2 > compared,
            "{with_findings} of {compared}"
        );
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
                assert_eq!(bytes.has_ascii_ci(v, b), want, "{v:?} {b:#04x}");
            }
        }
    }
}
