//! Matcher compile (contract §4.4, ADR-11, FW-R40, FW-R44).
//!
//! Rules are expanded into groups keyed by (target, header selector, transform chain). Inside a
//! group:
//!
//! - linear `rx` rules with a required literal (the rule's `prefilter` list when every
//!   alternative of the pattern provably contains one of its literals, else literals extracted
//!   with `regex-syntax`, see [`crate::prefilter`]) sit behind one Aho-Corasick prefilter and
//!   are run one by one only when one of their literals occurs in the transformed value
//!   (single-byte literals are looked up in the value's byte set instead) and the value has a
//!   byte of each of the pattern's byte clauses ([`prefilter::byte_clauses`]);
//! - linear `rx` rules without a required literal form one `RegexSet` (a multi-pattern
//!   `regex-automata` meta regex) that runs on every value;
//! - `pm` rules share one ASCII case-insensitive Aho-Corasick automaton;
//! - `allOf` rules (every element must hold on the same value) whose first non-negated element
//!   has required literals (a regex's extracted literals, or a phrase list's phrases) sit behind
//!   the same prefilter; on a candidate, their elements run in order (each `rx` a meta regex,
//!   each `pm` its own Aho-Corasick automaton) until one fails; `allOf` rules without such
//!   literals are evaluated directly;
//! - `contains`, `beginsWith`, `endsWith`, `eq`, `ipMatch`, `lengthGt`, `detect` and
//!   `engine: backtrack` rules are evaluated directly.
//!
//! For values that a group's chain leaves unchanged, the multi-byte prefilter literals and the
//! `pm` phrases of all groups of the target kind are found in one merged scan
//! ([`MergedPrefilter`], one automaton shared by all kinds). Each group also knows the
//! shortest value any of its rules can match (`GroupMatcher::min_len`); shorter chain outputs
//! are not scanned.
//!
//! Groups with the same members share one compiled matcher. Every compiled object's heap size
//! is added up and checked against [`CompileLimits::max_compiled_bytes`]. A rule that fails to
//! compile is dropped with a diagnostic and the rest of the set compiles.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aho_corasick::{AhoCorasick, MatchKind as AcMatchKind};
use fastwaf_core::diag::codes;
use fastwaf_core::{CompileError, CompiledDetector, Detector, Diagnostic};
use fastwaf_ir::{AllOfItem, Family, Operator, RegexEngine, RuleIr, RuleSet, RuleSeverity};
use regex_automata::meta;
use regex_automata::util::syntax;
use regex_automata::{MatchKind, nfa::thompson::WhichCaptures};

use crate::backtrack::BacktrackRegex;
use crate::bounded::BoundedRegex;
use crate::eval::{EvalError, ScanBudget};
use crate::limits::CompileLimits;
use crate::loader::{MAX_ALL_OF_ITEMS, check_chain, parse_net, valid_rule_id};
use crate::prefilter;
use crate::target::{Target, TargetKind};
use crate::transform::{Transform, normalize_chain};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A compiled rule set: immutable, `Send + Sync`, shared behind an `Arc` by every request.
pub struct CompiledRuleSet {
    pub(crate) id: u64,
    name: String,
    version: String,
    pub(crate) rules: Vec<CompiledRule>,
    by_id: HashMap<String, u32>,
    pub(crate) chains: Vec<Vec<Transform>>,
    pub(crate) targets: Vec<Vec<GroupRef>>,
    pub(crate) matchers: Vec<GroupMatcher>,
    pub(crate) detectors: Vec<(String, Box<dyn CompiledDetector>)>,
    pub(crate) selectors: Vec<NameSel>,
    pub(crate) max_set_len: usize,
    pub(crate) max_prefiltered: usize,
    /// Per target kind: the multi-byte prefilter literals and `pm` phrases of all its groups
    /// in one merged scan.
    pub(crate) merged: Vec<Option<MergedPrefilter>>,
    /// Per target kind: no group has a selector, so a field's evaluation depends on its value
    /// and not on its name (except through `detect` rules), see `eval::Memo`.
    pub(crate) memo_kinds: Vec<bool>,
    memory: usize,
    /// Single-pattern regexes of set-only `rx` rules, built when a rule fires and its match
    /// metadata is wanted (bounded by [`CompiledRuleSet::MAX_EXPLAIN_REGEXES`]).
    pub(crate) explain_rx: std::sync::Mutex<HashMap<u32, Option<std::sync::Arc<BoundedRegex>>>>,
}

/// The multi-byte prefilter literals and the phrases of the `pm` rules of every group of one
/// target kind, found by one Aho-Corasick automaton (same settings as the per-group automata;
/// one automaton over the literals of every kind is shared by all kinds), so that a field
/// value that most chains leave unchanged is scanned once instead of once per group and once
/// per phrase set. The automata are ASCII case-insensitive, so the scan of the raw value also
/// serves chain outputs that equal it up to ASCII case (a `lowercase` chain, for example).
/// A candidate is a *slot*: `offsets[i] + local` for the group at
/// position `i` of the kind's group list and a local rule index of its prefilter, or
/// `offsets[i] + pf_len[i] + j` for its `j`-th `pm` rule; `offsets` has one more entry than
/// there are groups. Pattern `p` of the shared automaton gives the slots
/// `slots[slot_start[p]..slot_start[p + 1]]` of this kind (none when no group of the kind has
/// it). Pattern `p` occurs in a value exactly when it occurs for every group that has it, so a
/// group's candidates (and `pm` hits) from the merged scan equal those of its own automata.
pub(crate) struct MergedPrefilter {
    pub(crate) ac: AhoCorasick,
    pub(crate) slot_start: Vec<u32>,
    pub(crate) slots: Vec<u32>,
    pub(crate) offsets: Vec<u32>,
    pub(crate) pf_len: Vec<u32>,
}

/// A kind's merged literals before the shared automaton is built: `(pattern, slot)` pairs.
struct MergedKind {
    pairs: Vec<(u32, u32)>,
    offsets: Vec<u32>,
    pf_len: Vec<u32>,
}

impl MergedPrefilter {
    /// The slots of pattern `p`.
    pub(crate) fn pattern_slots(&self, p: usize) -> &[u32] {
        match (self.slot_start.get(p), self.slot_start.get(p + 1)) {
            (Some(&a), Some(&b)) => &self.slots[a as usize..b as usize],
            _ => &[],
        }
    }

    /// Collects the literals of one kind into the shared literal table (`None` when fewer
    /// than two of its groups have an automaton).
    fn collect(
        refs: &[GroupRef],
        matchers: &[GroupMatcher],
        literals: &mut Vec<Vec<u8>>,
        ids: &mut HashMap<Vec<u8>, u32>,
    ) -> Option<MergedKind> {
        let automata: usize = refs
            .iter()
            .map(|g| {
                let m = &matchers[g.matcher as usize];
                usize::from(m.prefilter.as_ref().is_some_and(|p| p.ac.is_some()))
                    + usize::from(m.pm.is_some())
            })
            .sum();
        if automata < 2 {
            return None;
        }
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        let mut offsets = vec![0u32];
        let mut pf_len = Vec::with_capacity(refs.len());
        let mut total = 0u32;
        let mut id = |lit: Vec<u8>| {
            *ids.entry(lit.clone()).or_insert_with(|| {
                literals.push(lit);
                (literals.len() - 1) as u32
            })
        };
        for g in refs {
            let m = &matchers[g.matcher as usize];
            let start = total;
            if let Some(pf) = &m.prefilter {
                for (lit, locals) in pf.literals.iter().zip(&pf.pattern_locals) {
                    let p = id(lit.clone());
                    pairs.extend(locals.iter().map(|l| (p, start + l)));
                }
                total += pf.rules.len() as u32;
            }
            pf_len.push(total - start);
            if let Some(pm) = &m.pm {
                let base = total;
                for (i, phrase) in pm.phrases.iter().enumerate() {
                    let p = id(phrase.to_ascii_lowercase());
                    pairs.extend(pm.pattern_rules[i].iter().map(|r| {
                        (
                            p,
                            base + pm.rules.iter().position(|x| x == r).unwrap_or(0) as u32,
                        )
                    }));
                }
                total += pm.rules.len() as u32;
            }
            offsets.push(total);
        }
        pairs.sort_unstable();
        pairs.dedup();
        Some(MergedKind {
            pairs,
            offsets,
            pf_len,
        })
    }

    /// Builds the merged prefilter of every kind over one shared automaton.
    fn build_all(
        targets: &[Vec<GroupRef>],
        matchers: &[GroupMatcher],
    ) -> Result<(Vec<Option<Self>>, usize), String> {
        let mut literals: Vec<Vec<u8>> = Vec::new();
        let mut ids: HashMap<Vec<u8>, u32> = HashMap::new();
        let kinds: Vec<Option<MergedKind>> = targets
            .iter()
            .map(|refs| Self::collect(refs, matchers, &mut literals, &mut ids))
            .collect();
        if literals.is_empty() {
            return Ok((kinds.iter().map(|_| None).collect(), 0));
        }
        let ac = ac_builder()
            .build(&literals)
            .map_err(|e| format!("merged prefilter automaton does not build: {e}"))?;
        let mut memory = ac.memory_usage();
        let n = literals.len();
        let out = kinds
            .into_iter()
            .map(|k| {
                k.map(|k| {
                    let mut slot_start = Vec::with_capacity(n + 1);
                    let mut i = 0;
                    for p in 0..=n as u32 {
                        while i < k.pairs.len() && k.pairs[i].0 < p {
                            i += 1;
                        }
                        slot_start.push(i as u32);
                    }
                    let m = MergedPrefilter {
                        ac: ac.clone(),
                        slot_start,
                        slots: k.pairs.iter().map(|&(_, s)| s).collect(),
                        offsets: k.offsets,
                        pf_len: k.pf_len,
                    };
                    memory += (m.slot_start.len() + m.slots.len() + 2 * m.offsets.len()) * 4;
                    m
                })
            })
            .collect();
        Ok((out, memory))
    }
}

impl std::fmt::Debug for CompiledRuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRuleSet")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("rules", &self.rules.len())
            .field("groups", &self.matchers.len())
            .field("memory", &self.memory)
            .finish()
    }
}

/// Result of a successful compile.
#[derive(Debug)]
pub struct CompileOutput {
    /// The compiled set (without the rejected rules).
    pub rule_set: CompiledRuleSet,
    /// Diagnostics of rejected rules (errors) and tolerated oddities (warnings).
    pub diagnostics: Vec<Diagnostic>,
}

/// Public view of one compiled rule.
#[derive(Clone, Copy, Debug)]
pub struct RuleInfo<'a> {
    /// Rule id.
    pub id: &'a str,
    /// Family.
    pub family: Family,
    /// Paranoia level.
    pub paranoia: u8,
    /// Severity.
    pub severity: RuleSeverity,
    /// Tags (exclusions may select by tag).
    pub tags: &'a [String],
    /// Normalized transform chain spelling.
    pub transforms: &'a [String],
}

pub(crate) struct CompiledRule {
    pub(crate) id: String,
    pub(crate) family: Family,
    pub(crate) paranoia: u8,
    pub(crate) severity: RuleSeverity,
    pub(crate) tags: Vec<String>,
    pub(crate) transforms: Vec<String>,
    pub(crate) op: Op,
    /// Exclusions (`!kind:selector`): target kind and selector index.
    pub(crate) exclusions: Vec<(TargetKind, u32)>,
    /// Pattern of a linear `rx` rule, compiled on demand for the match position of match
    /// metadata (the evaluation regexes are built without capture slots).
    pub(crate) rx_source: Option<Box<str>>,
}

/// A compiled field-name selector (`kind:<name>` or `kind:/regex/`).
pub(crate) enum NameSel {
    Exact { name: Vec<u8>, ci: bool },
    Regex(BoundedRegex),
}

impl NameSel {
    /// Tests `name` and charges the bytes and the regex call that costs.
    pub(crate) fn matches(&self, name: &[u8], budget: &mut ScanBudget) -> Result<bool, EvalError> {
        match self {
            NameSel::Exact { name: n, ci } => {
                budget.charge(n.len().min(name.len()) as u64, 0)?;
                Ok(if *ci {
                    name.eq_ignore_ascii_case(n)
                } else {
                    name == n.as_slice()
                })
            }
            NameSel::Regex(re) => budget.regex(re, name),
        }
    }

    fn memory(&self) -> usize {
        match self {
            NameSel::Exact { name, .. } => name.len(),
            NameSel::Regex(re) => re.memory_usage(),
        }
    }
}

/// Selectors shared by groups and exclusions, deduplicated by spelling.
#[derive(Default)]
struct SelectorTable {
    list: Vec<NameSel>,
    ids: HashMap<(bool, bool, String), u32>,
}

impl SelectorTable {
    fn intern(
        &mut self,
        t: &Target,
        limits: &CompileLimits,
        syn: &syntax::Config,
    ) -> Result<Option<u32>, String> {
        let Some(sel) = &t.selector else {
            return Ok(None);
        };
        let ci = t.selector_is_regex || t.kind.selector_case_insensitive();
        let key = (t.selector_is_regex, ci, sel.clone());
        if let Some(id) = self.ids.get(&key) {
            return Ok(Some(*id));
        }
        let compiled = if t.selector_is_regex {
            let re = BoundedRegex::new(
                &[sel],
                syn.case_insensitive(true),
                meta_config(limits, 1, false),
            )
            .map_err(|e| regex_diag(&e).1)?;
            NameSel::Regex(re)
        } else {
            NameSel::Exact {
                name: sel.as_bytes().to_vec(),
                ci,
            }
        };
        self.list.push(compiled);
        let id = (self.list.len() - 1) as u32;
        self.ids.insert(key, id);
        Ok(Some(id))
    }
}

pub(crate) enum Op {
    Rx(Option<BoundedRegex>),
    Backtrack(BacktrackRegex),
    Pm,
    Contains(memchr::memmem::Finder<'static>),
    BeginsWith(Vec<u8>),
    EndsWith(Vec<u8>),
    Eq(Vec<u8>),
    Detect(usize),
    IpMatch(Vec<ipnet::IpNet>),
    LengthGt(u64),
    AllOf(AllOfMatcher),
}

/// A compiled `allOf`: elements in rule order, each a linear matcher, optionally negated.
pub(crate) struct AllOfMatcher {
    pub(crate) parts: Vec<AllOfPart>,
}

pub(crate) struct AllOfPart {
    pub(crate) negated: bool,
    pub(crate) matcher: PartMatcher,
}

pub(crate) enum PartMatcher {
    Rx(BoundedRegex),
    Pm(AhoCorasick),
}

impl AllOfMatcher {
    fn memory(&self) -> usize {
        self.parts
            .iter()
            .map(|p| match &p.matcher {
                PartMatcher::Rx(re) => re.memory_usage(),
                PartMatcher::Pm(ac) => ac.memory_usage(),
            })
            .sum()
    }
}

pub(crate) struct GroupRef {
    pub(crate) selector: Option<u32>,
    pub(crate) chain: u32,
    pub(crate) matcher: u32,
    /// Field values shorter than this give chain outputs shorter than the matcher's
    /// `min_len` (chains never grow a value, except `utf8ToUnicode` up to twice).
    pub(crate) min_input: usize,
}

pub(crate) struct GroupMatcher {
    pub(crate) members: Vec<u32>,
    /// No value shorter than this matches any member: shorter chain outputs are not scanned.
    pub(crate) min_len: usize,
    pub(crate) set: Option<SetPart>,
    pub(crate) prefilter: Option<PrefilterPart>,
    pub(crate) pm: Option<PmPart>,
    pub(crate) direct: Vec<u32>,
}

pub(crate) struct SetPart {
    pub(crate) re: BoundedRegex,
    pub(crate) rules: Vec<u32>,
}

/// The prefilter of a group: a rule (`locals` index `rules`) is a candidate when one of its
/// literals occurs in the value, ASCII case-insensitively. Literals of two bytes or more share
/// one Aho-Corasick automaton (`ac`; pattern `i` belongs to the rules `pattern_locals[i]`).
/// Single-byte literals are looked up in the set of bytes of the value instead: the bytes
/// that occur in the value and in `byte_mask` (each one-byte literal and, for an ASCII letter,
/// its other case) select the rules `byte_lists[byte_slot[b]]`. That gives the same
/// candidates without one automaton match per occurrence of a common byte; rules with an
/// empty literal are always candidates (`always`).
pub(crate) struct PrefilterPart {
    pub(crate) ac: Option<AhoCorasick>,
    pub(crate) literals: Vec<Vec<u8>>,
    pub(crate) pattern_locals: Vec<Vec<u32>>,
    pub(crate) byte_mask: prefilter::ByteClass,
    pub(crate) byte_slot: Box<[u16; 256]>,
    pub(crate) byte_lists: Vec<Vec<u32>>,
    pub(crate) always: Vec<u32>,
    pub(crate) rules: Vec<u32>,
    /// Per local rule: byte clauses its pattern requires (see [`prefilter::byte_clauses`]);
    /// a candidate whose clauses the value does not meet cannot match and is not run.
    pub(crate) clauses: Vec<Vec<prefilter::ByteClass>>,
}

pub(crate) struct PmPart {
    pub(crate) ac: AhoCorasick,
    /// Phrase `i` of the automaton (for the merged automaton).
    pub(crate) phrases: Vec<Vec<u8>>,
    pub(crate) pattern_rules: Vec<Vec<u32>>,
    pub(crate) rules: Vec<u32>,
}

struct Pending {
    rule: CompiledRule,
    targets: Vec<(Target, Option<u32>)>,
    chain: Vec<Transform>,
    rx_pattern: Option<String>,
    literals: Option<Vec<Vec<u8>>>,
    phrases: Vec<String>,
    clauses: Vec<prefilter::ByteClass>,
    /// No value shorter than this matches the rule.
    min_len: usize,
}

pub(crate) fn syntax_config(limits: &CompileLimits) -> syntax::Config {
    syntax::Config::new()
        .utf8(false)
        .nest_limit(limits.regex_nest_limit)
}

pub(crate) fn meta_config(limits: &CompileLimits, patterns: usize, many: bool) -> meta::Config {
    let n = patterns.max(1);
    meta::Config::new()
        .match_kind(if many {
            MatchKind::All
        } else {
            MatchKind::LeftmostFirst
        })
        .utf8_empty(false)
        .which_captures(WhichCaptures::None)
        .nfa_size_limit(Some(limits.regex_size_limit.saturating_mul(n)))
        .onepass_size_limit(Some(limits.regex_size_limit))
        .dfa_size_limit(Some(limits.regex_dfa_size_limit))
        .hybrid_cache_capacity(limits.regex_dfa_size_limit.saturating_mul(n.min(8)))
}

pub(crate) fn regex_diag(e: &meta::BuildError) -> (&'static str, String) {
    if e.size_limit().is_some() {
        (
            codes::RULE_REGEX_TOO_LARGE,
            "regex exceeds the compiled size limit; rule rejected".to_owned(),
        )
    } else {
        let msg: String = e
            .to_string()
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        (
            codes::RULE_REGEX_INVALID,
            format!("regex does not compile ({msg}); rule rejected"),
        )
    }
}

fn ac_builder() -> aho_corasick::AhoCorasickBuilder {
    let mut b = AhoCorasick::builder();
    b.ascii_case_insensitive(true)
        .match_kind(AcMatchKind::Standard);
    b
}

impl CompiledRuleSet {
    /// Compiles a rule set. `detectors` are the registered detector plugins (the binary's
    /// `PluginRegistry::detectors`); each referenced detector is compiled once with a `null`
    /// configuration. Rules that fail are dropped with diagnostics; the result is an error only
    /// when the whole set is over [`CompileLimits::max_rules`] or
    /// [`CompileLimits::max_compiled_bytes`], or a shared automaton cannot be built.
    pub fn compile(
        set: &RuleSet,
        detectors: &[Arc<dyn Detector>],
        limits: &CompileLimits,
    ) -> Result<CompileOutput, CompileError> {
        let source = format!("rules:{}", set.name);
        if set.rules.len() > limits.max_rules {
            return Err(CompileError::from_diagnostic(
                Diagnostic::error(
                    codes::RULES_NODES,
                    format!("{} rules, limit {}", set.rules.len(), limits.max_rules),
                )
                .with_source(source),
            ));
        }
        let mut diags = Vec::new();
        let mut compiled_detectors: Vec<(String, Box<dyn CompiledDetector>)> = Vec::new();
        let mut pending: Vec<Pending> = Vec::new();
        let mut seen: HashMap<String, ()> = HashMap::new();
        let mut memory = 0usize;
        let syn = syntax_config(limits);
        let mut selectors = SelectorTable::default();

        for (i, rule) in set.rules.iter().enumerate() {
            let ptr = format!("/rules/{i}");
            if seen.contains_key(&rule.id) {
                diags.push(
                    Diagnostic::error(codes::RULE_INVALID, "duplicate rule id; rule rejected")
                        .with_source(source.clone())
                        .with_pointer(format!("{ptr}/id")),
                );
                continue;
            }
            match compile_rule(
                rule,
                &ptr,
                detectors,
                &mut compiled_detectors,
                &mut selectors,
                limits,
                &syn,
            ) {
                Ok((p, warns)) => {
                    seen.insert(rule.id.clone(), ());
                    memory = memory.saturating_add(op_memory(&p.rule.op));
                    pending.push(p);
                    diags.extend(warns.into_iter().map(|(code, p, m)| {
                        Diagnostic::warning(code, m)
                            .with_source(source.clone())
                            .with_pointer(p)
                    }));
                }
                Err(errs) => diags.extend(errs.into_iter().map(|(code, p, m)| {
                    Diagnostic::error(code, m)
                        .with_source(source.clone())
                        .with_pointer(p)
                })),
            }
        }

        let mut chain_ids: HashMap<Vec<Transform>, u32> = HashMap::new();
        let mut chains: Vec<Vec<Transform>> = Vec::new();
        let mut keys: BTreeMap<(usize, u32, Option<u32>), Vec<u32>> = BTreeMap::new();
        for (idx, p) in pending.iter().enumerate() {
            let chain = *chain_ids.entry(p.chain.clone()).or_insert_with(|| {
                chains.push(p.chain.clone());
                (chains.len() - 1) as u32
            });
            for (t, sel) in &p.targets {
                let members = keys.entry((t.kind.index(), chain, *sel)).or_default();
                if members.last() != Some(&(idx as u32)) {
                    members.push(idx as u32);
                }
            }
        }

        let mut matcher_ids: HashMap<Vec<u32>, u32> = HashMap::new();
        let mut matchers: Vec<GroupMatcher> = Vec::new();
        let mut targets: Vec<Vec<GroupRef>> =
            (0..TargetKind::ALL.len()).map(|_| Vec::new()).collect();
        let mut max_set_len = 0usize;
        let mut max_prefiltered = 0usize;
        for ((kind, chain, selector), members) in keys {
            let matcher = match matcher_ids.get(&members) {
                Some(m) => *m,
                None => {
                    let m = build_matcher(&members, &pending, limits).map_err(|m| {
                        CompileError::from_diagnostic(
                            Diagnostic::error(codes::RULE_SET_TOO_LARGE, m)
                                .with_source(source.clone()),
                        )
                    })?;
                    memory = memory.saturating_add(matcher_memory(&m));
                    if let Some(s) = &m.set {
                        max_set_len = max_set_len.max(s.rules.len());
                    }
                    if let Some(p) = &m.prefilter {
                        max_prefiltered = max_prefiltered.max(p.rules.len());
                    }
                    matchers.push(m);
                    let id = (matchers.len() - 1) as u32;
                    matcher_ids.insert(members, id);
                    id
                }
            };
            let min_len = matchers[matcher as usize].min_len;
            let min_input = if chains[chain as usize].contains(&Transform::Utf8ToUnicode) {
                min_len.div_ceil(2)
            } else {
                min_len
            };
            targets[kind].push(GroupRef {
                selector,
                chain,
                matcher,
                min_input,
            });
        }

        let (merged, merged_memory) =
            MergedPrefilter::build_all(&targets, &matchers).map_err(|m| {
                CompileError::from_diagnostic(
                    Diagnostic::error(codes::RULE_SET_TOO_LARGE, m).with_source(source.clone()),
                )
            })?;
        memory = memory.saturating_add(merged_memory);

        memory = memory.saturating_add(selectors.list.iter().map(NameSel::memory).sum());
        if memory > limits.max_compiled_bytes {
            return Err(CompileError {
                diagnostics: {
                    diags.push(
                        Diagnostic::error(
                            codes::RULE_SET_TOO_LARGE,
                            format!(
                                "compiled rule set is {memory} bytes, limit {}",
                                limits.max_compiled_bytes
                            ),
                        )
                        .with_source(source),
                    );
                    diags
                },
            });
        }

        let memo_kinds = targets
            .iter()
            .map(|refs| refs.iter().all(|g| g.selector.is_none()))
            .collect();
        let rules: Vec<CompiledRule> = pending.into_iter().map(|p| p.rule).collect();
        let by_id = rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id.clone(), i as u32))
            .collect();
        Ok(CompileOutput {
            rule_set: CompiledRuleSet {
                id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                name: set.name.clone(),
                version: set.version.clone(),
                rules,
                by_id,
                chains,
                targets,
                matchers,
                detectors: compiled_detectors,
                selectors: selectors.list,
                max_set_len,
                max_prefiltered,
                merged,
                memo_kinds,
                memory,
                explain_rx: std::sync::Mutex::new(HashMap::new()),
            },
            diagnostics: diags,
        })
    }

    /// Most cached single-pattern regexes for match metadata.
    pub(crate) const MAX_EXPLAIN_REGEXES: usize = 256;

    /// Rule set name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Rule set version.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Number of compiled rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when no rule compiled.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Number of distinct compiled group matchers.
    pub fn group_count(&self) -> usize {
        self.matchers.len()
    }

    /// Accounted heap size of the compiled automata, in bytes. Lazy DFA caches are per thread
    /// and bounded separately by `regex_dfa_size_limit` per pattern (8 × for a `RegexSet`).
    pub fn memory_usage(&self) -> usize {
        self.memory
    }

    /// Looks up a rule by id.
    pub fn rule(&self, id: &str) -> Option<RuleInfo<'_>> {
        self.by_id.get(id).map(|i| self.info(*i as usize))
    }

    /// Every rule, in rule set order.
    pub fn rules(&self) -> impl Iterator<Item = RuleInfo<'_>> {
        (0..self.rules.len()).map(|i| self.info(i))
    }

    pub(crate) fn index_of(&self, id: &str) -> Option<u32> {
        self.by_id.get(id).copied()
    }

    fn info(&self, i: usize) -> RuleInfo<'_> {
        let r = &self.rules[i];
        RuleInfo {
            id: &r.id,
            family: r.family,
            paranoia: r.paranoia,
            severity: r.severity,
            tags: &r.tags,
            transforms: &r.transforms,
        }
    }
}

type Err3 = (&'static str, String, String);

/// Prefilter literals of a rule (`None`: evaluated without a prefilter).
type Literals = Option<Vec<Vec<u8>>>;

fn compile_rule(
    rule: &RuleIr,
    ptr: &str,
    detectors: &[Arc<dyn Detector>],
    compiled_detectors: &mut Vec<(String, Box<dyn CompiledDetector>)>,
    selectors: &mut SelectorTable,
    limits: &CompileLimits,
    syn: &syntax::Config,
) -> Result<(Pending, Vec<Err3>), Vec<Err3>> {
    let mut errs: Vec<Err3> = Vec::new();
    let mut warns: Vec<Err3> = Vec::new();
    let at = |f: &str| format!("{ptr}/{f}");
    if !valid_rule_id(&rule.id) {
        errs.push((
            codes::RULE_INVALID,
            at("id"),
            "invalid rule id; rule rejected".into(),
        ));
    }
    if !(1..=4).contains(&rule.paranoia) {
        errs.push((
            codes::RULE_INVALID,
            at("paranoia"),
            "paranoia must be 1-4; rule rejected".into(),
        ));
    }
    let mut targets: Vec<(Target, Option<u32>)> = Vec::new();
    let mut exclusions: Vec<(TargetKind, u32)> = Vec::new();
    for (j, t) in rule.targets.iter().enumerate() {
        match Target::parse(t) {
            Some(t) => match selectors.intern(&t, limits, syn) {
                Ok(sel) => {
                    if t.negated {
                        if let Some(sel) = sel
                            && !exclusions.contains(&(t.kind, sel))
                        {
                            exclusions.push((t.kind, sel));
                        }
                    } else if !targets.iter().any(|(x, _)| *x == t) {
                        targets.push((t, sel));
                    }
                }
                Err(m) => errs.push((
                    codes::RULE_REGEX_INVALID,
                    at(&format!("targets/{j}")),
                    format!("selector regex: {m}"),
                )),
            },
            None => errs.push((
                codes::RULE_UNKNOWN_TARGET,
                at(&format!("targets/{j}")),
                "unknown target; rule rejected".into(),
            )),
        }
    }
    if rule.targets.is_empty() {
        errs.push((
            codes::RULE_INVALID,
            at("targets"),
            "no targets; rule rejected".into(),
        ));
    } else if targets.is_empty() && errs.is_empty() {
        errs.push((
            codes::RULE_INVALID,
            at("targets"),
            "only exclusions, no positive target; rule rejected".into(),
        ));
    }
    let mut chain = Vec::new();
    for (j, t) in rule.transforms.iter().enumerate() {
        match Transform::from_name(t) {
            Some(t) => chain.push(t),
            None => errs.push((
                codes::RULE_UNKNOWN_TRANSFORM,
                at(&format!("transforms/{j}")),
                "unknown transform; rule rejected".into(),
            )),
        }
    }
    if let Err(m) = check_chain(&chain) {
        errs.push((
            codes::RULE_INVALID,
            at("transforms"),
            format!("{m}; rule rejected"),
        ));
    }
    let chain = normalize_chain(&chain);
    if chain.len() > limits.max_chain_len {
        errs.push((
            codes::RULE_INVALID,
            at("transforms"),
            format!(
                "more than {} transforms; rule rejected",
                limits.max_chain_len
            ),
        ));
    }
    if !rule.r#match.prefilter.is_empty() && !matches!(rule.r#match.op, Operator::Rx(_)) {
        warns.push((
            codes::RULE_INVALID,
            at("match/prefilter"),
            "prefilter ignored: only valid with rx".into(),
        ));
    }
    if rule.engine == RegexEngine::Backtrack && !matches!(rule.r#match.op, Operator::Rx(_)) {
        warns.push((
            codes::RULE_INVALID,
            at("engine"),
            "engine backtrack ignored: only valid with rx".into(),
        ));
    }
    if !errs.is_empty() {
        return Err(errs);
    }

    let mut rx_pattern = None;
    let mut literals = None;
    let mut phrases = Vec::new();
    let mut clauses = Vec::new();
    let op_at = |k: &str| format!("{ptr}/match/{k}");
    let op = match &rule.r#match.op {
        Operator::Rx(p) => {
            if p.len() > limits.max_pattern_bytes {
                return Err(vec![(
                    codes::RULE_REGEX_TOO_LARGE,
                    op_at("rx"),
                    "pattern too long; rule rejected".into(),
                )]);
            }
            if rule.engine == RegexEngine::Backtrack {
                let listed = limits
                    .backtrack_allow_list
                    .as_ref()
                    .is_none_or(|l| l.contains(&rule.id));
                if !listed {
                    return Err(vec![(
                        codes::RULE_BACKTRACK_NOT_LISTED,
                        at("engine"),
                        "engine backtrack not allowed for this rule; rule rejected".into(),
                    )]);
                }
                match BacktrackRegex::compile(p, limits) {
                    Ok(re) => Op::Backtrack(re),
                    Err(m) => {
                        let m: String = m
                            .chars()
                            .map(|c| if c.is_control() { ' ' } else { c })
                            .collect();
                        return Err(vec![(
                            codes::RULE_REGEX_INVALID,
                            op_at("rx"),
                            format!("regex does not compile ({m}); rule rejected"),
                        )]);
                    }
                }
            } else {
                let re =
                    BoundedRegex::new(&[p], *syn, meta_config(limits, 1, false)).map_err(|e| {
                        let (code, mut m) = regex_diag(&e);
                        if e.size_limit().is_none() && BacktrackRegex::compile(p, limits).is_ok() {
                            m = "the pattern uses look-around or back-references, which need the \
                                 backtracking engine (engine: backtrack); rule rejected"
                                .to_owned();
                        }
                        vec![(code, op_at("rx"), m)]
                    })?;
                if limits.prefilter {
                    literals = if rule.r#match.prefilter.is_empty() {
                        prefilter::extract(p, syn)
                    } else {
                        let explicit = prefilter::normalize(
                            rule.r#match.prefilter.iter().map(|s| s.as_bytes()),
                        );
                        if prefilter::covers(p, syn, &explicit) {
                            Some(explicit)
                        } else {
                            warns.push((
                                codes::RULE_INVALID,
                                at("match/prefilter"),
                                "prefilter literals are not required by every alternative of \
                                 the pattern; replaced by extracted literals"
                                    .into(),
                            ));
                            prefilter::extract(p, syn)
                        }
                    };
                }
                if literals.is_some() {
                    clauses = prefilter::byte_clauses(p, syn);
                    Op::Rx(Some(re))
                } else {
                    rx_pattern = Some(p.clone());
                    Op::Rx(None)
                }
            }
        }
        Operator::Pm(list) => {
            if list.is_empty() || list.iter().any(String::is_empty) {
                return Err(vec![(
                    codes::RULE_INVALID,
                    op_at("pm"),
                    "pm needs non-empty phrases; rule rejected".into(),
                )]);
            }
            phrases = list.clone();
            Op::Pm
        }
        Operator::Contains(s) => {
            Op::Contains(memchr::memmem::Finder::new(s.as_bytes()).into_owned())
        }
        Operator::BeginsWith(s) => Op::BeginsWith(s.as_bytes().to_vec()),
        Operator::EndsWith(s) => Op::EndsWith(s.as_bytes().to_vec()),
        Operator::Eq(s) => Op::Eq(s.as_bytes().to_vec()),
        Operator::Detect(id) => {
            let idx = match compiled_detectors.iter().position(|(d, _)| d == id) {
                Some(i) => i,
                None => {
                    let Some(det) = detectors.iter().find(|d| d.id() == id) else {
                        return Err(vec![(
                            codes::RULE_UNKNOWN_DETECTOR,
                            op_at("detect"),
                            "detector not registered; rule rejected".into(),
                        )]);
                    };
                    let compiled = det.compile(&serde_json::Value::Null).map_err(|e| {
                        e.diagnostics
                            .into_iter()
                            .map(|d| (d.code, op_at("detect"), d.message))
                            .collect::<Vec<_>>()
                    })?;
                    compiled_detectors.push((id.clone(), compiled));
                    compiled_detectors.len() - 1
                }
            };
            Op::Detect(idx)
        }
        Operator::IpMatch(list) => {
            let mut nets = Vec::with_capacity(list.len());
            for (j, s) in list.iter().enumerate() {
                match parse_net(s) {
                    Some(n) => nets.push(n),
                    None => {
                        return Err(vec![(
                            codes::RULE_INVALID,
                            op_at(&format!("ipMatch/{j}")),
                            "not an IP address or CIDR; rule rejected".into(),
                        )]);
                    }
                }
            }
            if nets.is_empty() {
                return Err(vec![(
                    codes::RULE_INVALID,
                    op_at("ipMatch"),
                    "ipMatch needs networks; rule rejected".into(),
                )]);
            }
            Op::IpMatch(nets)
        }
        Operator::LengthGt(n) => Op::LengthGt(*n),
        Operator::AllOf(items) => {
            let (m, lits, first) = compile_all_of(items, &op_at("allOf"), limits, syn)?;
            literals = lits;
            clauses = first;
            Op::AllOf(m)
        }
    };
    let rx_min = |p: &str| {
        syntax::parse_with(p, syn)
            .ok()
            .map_or(0, |h| h.properties().minimum_len().unwrap_or(usize::MAX))
    };
    let phrase_min = |list: &[String]| list.iter().map(String::len).min().unwrap_or(0);
    let min_len = match (&rule.r#match.op, &op) {
        (_, Op::Backtrack(_) | Op::Detect(_) | Op::IpMatch(_)) => 0,
        (Operator::Rx(p), _) => rx_min(p),
        (Operator::Pm(list), _) => phrase_min(list),
        (Operator::Contains(v) | Operator::BeginsWith(v) | Operator::EndsWith(v), _) => v.len(),
        (Operator::Eq(v), _) => v.len(),
        (Operator::LengthGt(n), _) => {
            usize::try_from(*n).map_or(usize::MAX, |n| n.saturating_add(1))
        }
        (Operator::AllOf(items), _) => items
            .iter()
            .map(|i| match i {
                AllOfItem::Rx(p) => rx_min(p),
                AllOfItem::Pm(list) => phrase_min(list),
                AllOfItem::Not(_) => 0,
            })
            .max()
            .unwrap_or(0),
        _ => 0,
    };
    Ok((
        Pending {
            rule: CompiledRule {
                id: rule.id.clone(),
                family: rule.family,
                paranoia: rule.paranoia,
                severity: rule.severity,
                tags: rule.tags.clone(),
                transforms: chain.iter().map(|t| t.name().to_owned()).collect(),
                op,
                exclusions,
                rx_source: match (&rule.r#match.op, rule.engine) {
                    (Operator::Rx(p), RegexEngine::Linear) => Some(p.clone().into_boxed_str()),
                    _ => None,
                },
            },
            targets,
            chain,
            rx_pattern,
            literals,
            phrases,
            clauses,
            min_len,
        },
        warns,
    ))
}

/// Compiles an `allOf` list. Returns the matcher, the prefilter literals of its first
/// non-negated element (`None` without a prefilter or when that element has no required
/// literal; the rule is then evaluated directly) and the byte clauses of its first element
/// when that element is not negated (empty otherwise): when the value does not meet them, the
/// first element fails, which is where [`AllOfMatcher::is_match`] stops.
fn compile_all_of(
    items: &[AllOfItem],
    at: &str,
    limits: &CompileLimits,
    syn: &syntax::Config,
) -> Result<(AllOfMatcher, Literals, Vec<prefilter::ByteClass>), Vec<Err3>> {
    let invalid =
        |p: String, m: &str| vec![(codes::RULE_INVALID, p, format!("{m}; rule rejected"))];
    if items.is_empty() || items.len() > MAX_ALL_OF_ITEMS {
        return Err(invalid(
            at.to_owned(),
            &format!("allOf must have 1 to {MAX_ALL_OF_ITEMS} elements"),
        ));
    }
    let mut parts = Vec::with_capacity(items.len());
    let mut literals: Option<Literals> = None;
    let mut first = Vec::new();
    for (j, item) in items.iter().enumerate() {
        let (negated, inner, here) = match item {
            AllOfItem::Not(inner) => (true, inner.as_ref(), format!("{at}/{j}/not")),
            other => (false, other, format!("{at}/{j}")),
        };
        let matcher = match inner {
            AllOfItem::Rx(p) => {
                if p.is_empty() {
                    return Err(invalid(format!("{here}/rx"), "empty pattern"));
                }
                if p.len() > limits.max_pattern_bytes {
                    return Err(vec![(
                        codes::RULE_REGEX_TOO_LARGE,
                        format!("{here}/rx"),
                        "pattern too long; rule rejected".into(),
                    )]);
                }
                let re =
                    BoundedRegex::new(&[p], *syn, meta_config(limits, 1, false)).map_err(|e| {
                        let (code, m) = regex_diag(&e);
                        vec![(code, format!("{here}/rx"), m)]
                    })?;
                if !negated && literals.is_none() {
                    literals = Some(if limits.prefilter {
                        prefilter::extract(p, syn)
                    } else {
                        None
                    });
                }
                if j == 0 && !negated && limits.prefilter {
                    first = prefilter::byte_clauses(p, syn);
                }
                PartMatcher::Rx(re)
            }
            AllOfItem::Pm(list) => {
                if list.is_empty() || list.iter().any(String::is_empty) {
                    return Err(invalid(format!("{here}/pm"), "pm needs non-empty phrases"));
                }
                let ac = ac_builder().build(list).map_err(|e| {
                    invalid(
                        format!("{here}/pm"),
                        &format!("phrase automaton does not build: {e}"),
                    )
                })?;
                if !negated && literals.is_none() {
                    literals = Some(
                        limits
                            .prefilter
                            .then(|| prefilter::normalize(list.iter().map(|s| s.as_bytes()))),
                    );
                }
                if j == 0 && !negated && limits.prefilter {
                    let phrases: Vec<&[u8]> = list.iter().map(|s| s.as_bytes()).collect();
                    first = prefilter::phrase_clauses(&phrases);
                }
                PartMatcher::Pm(ac)
            }
            AllOfItem::Not(_) => {
                return Err(invalid(here, "not may wrap only rx or pm"));
            }
        };
        parts.push(AllOfPart { negated, matcher });
    }
    let Some(literals) = literals else {
        return Err(invalid(
            at.to_owned(),
            "allOf needs at least one element that is not negated",
        ));
    };
    Ok((AllOfMatcher { parts }, literals, first))
}

fn op_memory(op: &Op) -> usize {
    match op {
        Op::AllOf(m) => m.memory(),
        Op::Rx(Some(re)) => re.memory_usage(),
        Op::Rx(None) | Op::Pm | Op::Detect(_) | Op::LengthGt(_) => 0,
        Op::Backtrack(re) => re.approx_bytes(),
        Op::Contains(f) => f.needle().len(),
        Op::BeginsWith(v) | Op::EndsWith(v) | Op::Eq(v) => v.len(),
        Op::IpMatch(n) => n.len() * std::mem::size_of::<ipnet::IpNet>(),
    }
}

fn matcher_memory(m: &GroupMatcher) -> usize {
    let mut total = m.members.len() * 4 + m.direct.len() * 4;
    if let Some(s) = &m.set {
        total = total.saturating_add(s.re.memory_usage() + s.rules.len() * 4);
    }
    if let Some(p) = &m.prefilter {
        let ac = p.ac.as_ref().map_or(0, AhoCorasick::memory_usage);
        total = total.saturating_add(ac + p.rules.len() * 4 + p.always.len() * 4);
        total = total.saturating_add(p.pattern_locals.iter().map(|v| v.len() * 4 + 24).sum());
        total = total
            .saturating_add(512 + p.byte_lists.iter().map(|v| v.len() * 4 + 24).sum::<usize>());
        total = total.saturating_add(p.literals.iter().map(|l| l.len() + 24).sum());
        total = total.saturating_add(p.clauses.iter().map(|c| c.len() * 32 + 24).sum());
    }
    if let Some(p) = &m.pm {
        total = total.saturating_add(p.ac.memory_usage() + p.rules.len() * 4);
        total = total.saturating_add(p.pattern_rules.iter().map(|v| v.len() * 4 + 24).sum());
        total = total.saturating_add(p.phrases.iter().map(|v| v.len() + 24).sum());
    }
    total
}

fn build_matcher(
    members: &[u32],
    pending: &[Pending],
    limits: &CompileLimits,
) -> Result<GroupMatcher, String> {
    let mut set_rules = Vec::new();
    let mut set_patterns: Vec<&str> = Vec::new();
    let mut pf_rules = Vec::new();
    let mut pf_literals: Vec<Vec<u8>> = Vec::new();
    let mut pf_lit_ids: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut pf_locals: Vec<Vec<u32>> = Vec::new();
    let mut pf_clauses: Vec<Vec<prefilter::ByteClass>> = Vec::new();
    let mut pm_rules = Vec::new();
    let mut pm_phrases: Vec<&[u8]> = Vec::new();
    let mut pm_ids: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut pm_map: Vec<Vec<u32>> = Vec::new();
    let mut direct = Vec::new();

    for &r in members {
        let p = &pending[r as usize];
        match &p.rule.op {
            Op::Rx(None) => {
                set_rules.push(r);
                set_patterns.push(p.rx_pattern.as_deref().unwrap_or(""));
            }
            Op::Rx(Some(_)) | Op::AllOf(_) if p.literals.is_some() => {
                let local = pf_rules.len() as u32;
                pf_rules.push(r);
                pf_clauses.push(p.clauses.clone());
                for lit in p.literals.iter().flatten() {
                    let id = *pf_lit_ids.entry(lit.clone()).or_insert_with(|| {
                        pf_literals.push(lit.clone());
                        pf_locals.push(Vec::new());
                        pf_literals.len() - 1
                    });
                    if pf_locals[id].last() != Some(&local) {
                        pf_locals[id].push(local);
                    }
                }
            }
            Op::Pm => {
                pm_rules.push(r);
                for ph in &p.phrases {
                    let key = ph.as_bytes().to_ascii_lowercase();
                    let id = match pm_ids.get(&key) {
                        Some(id) => *id,
                        None => {
                            pm_phrases.push(ph.as_bytes());
                            pm_map.push(Vec::new());
                            pm_ids.insert(key, pm_map.len() - 1);
                            pm_map.len() - 1
                        }
                    };
                    if pm_map[id].last() != Some(&r) {
                        pm_map[id].push(r);
                    }
                }
            }
            _ => direct.push(r),
        }
    }

    let set = if set_rules.is_empty() {
        None
    } else {
        let re = BoundedRegex::new(
            &set_patterns,
            syntax_config(limits),
            meta_config(limits, set_rules.len(), true),
        )
        .map_err(|e| format!("RegexSet does not compile: {}", regex_diag(&e).1))?;
        Some(SetPart {
            re,
            rules: set_rules,
        })
    };
    let prefilter = if pf_rules.is_empty() {
        None
    } else {
        let mut multi: Vec<Vec<u8>> = Vec::new();
        let mut pattern_locals: Vec<Vec<u32>> = Vec::new();
        let mut byte_mask = [0u64; 4];
        let mut byte_slot = Box::new([u16::MAX; 256]);
        let mut byte_lists: Vec<Vec<u32>> = Vec::new();
        let mut always: Vec<u32> = Vec::new();
        for (lit, locals) in pf_literals.into_iter().zip(pf_locals) {
            match lit.as_slice() {
                [] => always.extend(locals),
                [b] => {
                    let variants = if b.is_ascii_alphabetic() {
                        vec![b.to_ascii_lowercase(), b.to_ascii_uppercase()]
                    } else {
                        vec![*b]
                    };
                    for v in variants {
                        byte_mask[usize::from(v >> 6)] |= 1 << (v & 63);
                        let slot = &mut byte_slot[usize::from(v)];
                        if *slot == u16::MAX {
                            byte_lists.push(Vec::new());
                            *slot = (byte_lists.len() - 1) as u16;
                        }
                        let list = &mut byte_lists[usize::from(*slot)];
                        list.extend(&locals);
                        list.sort_unstable();
                        list.dedup();
                    }
                }
                _ => {
                    multi.push(lit);
                    pattern_locals.push(locals);
                }
            }
        }
        always.sort_unstable();
        always.dedup();
        let ac = if multi.is_empty() {
            None
        } else {
            Some(
                ac_builder()
                    .build(&multi)
                    .map_err(|e| format!("prefilter automaton does not build: {e}"))?,
            )
        };
        Some(PrefilterPart {
            ac,
            literals: multi,
            pattern_locals,
            byte_mask,
            byte_slot,
            byte_lists,
            always,
            rules: pf_rules,
            clauses: pf_clauses,
        })
    };
    let pm = if pm_rules.is_empty() {
        None
    } else {
        let ac = ac_builder()
            .build(&pm_phrases)
            .map_err(|e| format!("pm automaton does not build: {e}"))?;
        Some(PmPart {
            ac,
            phrases: pm_phrases.iter().map(|p| p.to_vec()).collect(),
            pattern_rules: pm_map,
            rules: pm_rules,
        })
    };
    Ok(GroupMatcher {
        members: members.to_vec(),
        min_len: members
            .iter()
            .map(|&r| pending[r as usize].min_len)
            .min()
            .unwrap_or(0),
        set,
        prefilter,
        pm,
        direct,
    })
}
