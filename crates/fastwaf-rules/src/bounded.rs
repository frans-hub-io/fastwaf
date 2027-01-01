//! Regex searches that can stop: the linear engine for haystacks of any size, with a question
//! to the caller whether to go on every millisecond or so.
//!
//! The regex engine reads a haystack in time linear in its length, but the factor grows with
//! the pattern: a counted repetition such as `.{5000}` keeps thousands of positions alive at
//! once, and a search that already runs cannot be stopped. [`BoundedRegex`] compares haystack
//! bytes times pattern width with [`DIRECT_STEPS`]. Below it runs the plain engine, which then
//! takes a few milliseconds at most. Above it walks the same automaton itself, first as a lazy
//! DFA (about a nanosecond per byte), and when that one gives up (states that do not fit its
//! cache, a Unicode word boundary next to a byte that is not ASCII) as an NFA simulation. Both
//! give the answer of the plain engine.

use std::ops::Range;
use std::sync::{Mutex, OnceLock};

use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{self, DFA};
use regex_automata::nfa::thompson::{self, NFA, State, WhichCaptures};
use regex_automata::util::primitives::StateID;
use regex_automata::util::syntax;
use regex_automata::{Input, MatchKind, PatternID, PatternSet, meta};
use regex_syntax::hir::{Class, Hir, HirKind};

/// Haystack bytes times automaton states ([`BoundedRegex::steps`]) up to which the plain engine runs; about 10 ms at worst.
pub const DIRECT_STEPS: u64 = 4 * 1024 * 1024;

/// Simulation steps between two questions; about a millisecond.
const STEPS_PER_ASK: u64 = 256 * 1024;

/// Most haystack bytes between two questions.
const MAX_BLOCK: usize = 16 * 1024;

/// A lazy DFA cache or simulation scratch larger than this is freed after the search.
const KEEP_BYTES: usize = 256 * 1024;

/// The caller asked the search to stop; there is no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("search stopped")
    }
}

impl std::error::Error for Stopped {}

/// Asked during a search; true ends it.
pub type StopFn<'a> = &'a dyn Fn() -> bool;

/// A bound of the automaton states a search visits for one haystack byte: only the positions of
/// the pattern (literal bytes and classes, times the counts of repetitions) that read the byte
/// go on, and from there every branch may be entered.
#[derive(Clone)]
pub(crate) struct Width {
    /// For every byte, the positions that read it.
    readers: [u64; 256],
    branches: u64,
}

impl Width {
    pub(crate) fn new() -> Width {
        Width {
            readers: [0; 256],
            branches: 0,
        }
    }

    pub(crate) fn branch(&mut self, n: u64) {
        self.branches = self.branches.saturating_add(n);
    }

    pub(crate) fn range(&mut self, from: u8, to: u8, n: u64) {
        for c in &mut self.readers[usize::from(from)..=usize::from(to)] {
            *c = c.saturating_add(n);
        }
    }

    fn add(&mut self, hir: &Hir, n: u64) {
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => {}
            HirKind::Literal(l) => l.0.iter().for_each(|&b| self.range(b, b, n)),
            HirKind::Class(Class::Bytes(c)) => {
                c.iter().for_each(|r| self.range(r.start(), r.end(), n));
            }
            HirKind::Class(Class::Unicode(c)) => {
                let mut wide = false;
                for r in c.iter() {
                    if let Ok(from) = u8::try_from(r.start())
                        && from < 0x80
                    {
                        self.range(from, u8::try_from(r.end()).unwrap_or(0x7f).min(0x7f), n);
                    }
                    wide |= r.end() >= '\u{80}';
                }
                if wide {
                    self.range(0x80, 0xff, n.saturating_mul(4));
                }
            }
            HirKind::Repetition(r) => {
                let n = n.saturating_mul(u64::from(r.max.unwrap_or(r.min).max(1)));
                self.branch(n);
                self.add(&r.sub, n);
            }
            HirKind::Capture(c) => self.add(&c.sub, n),
            HirKind::Concat(v) => v.iter().for_each(|h| self.add(h, n)),
            HirKind::Alternation(v) => {
                // The compiler makes one tree of an alternation of literals.
                let words = v.iter().all(|h| matches!(h.kind(), HirKind::Literal(_)));
                self.branch(if words {
                    n
                } else {
                    n.saturating_mul(v.len() as u64)
                });
                v.iter().for_each(|h| self.add(h, n));
            }
        }
    }

    /// This pattern `n` times over, added to `to`.
    pub(crate) fn repeat_into(&self, n: u64, to: &mut Width) {
        for (a, b) in to.readers.iter_mut().zip(&self.readers) {
            *a = a.saturating_add(b.saturating_mul(n));
        }
        to.branch(self.branches.saturating_mul(n));
    }

    pub(crate) fn states(&self) -> u64 {
        let readers = self.readers.iter().copied().max().unwrap_or(0);
        readers.saturating_add(self.branches).max(1)
    }
}

/// One pattern, or a set of patterns, searched with a bound on time.
pub struct BoundedRegex {
    plain: meta::Regex,
    patterns: Box<[Box<str>]>,
    syntax: syntax::Config,
    config: meta::Config,
    width: u64,
    stepped: OnceLock<Option<Box<Stepped>>>,
}

impl std::fmt::Debug for BoundedRegex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedRegex")
            .field("patterns", &self.patterns.len())
            .field("width", &self.width)
            .finish_non_exhaustive()
    }
}

impl BoundedRegex {
    /// Compiles `patterns` for the plain engine with `syntax` and `config`. The automaton for
    /// large haystacks is built on first use.
    pub fn new<P: AsRef<str>>(
        patterns: &[P],
        syntax: syntax::Config,
        config: meta::Config,
    ) -> Result<Self, Box<meta::BuildError>> {
        let plain = meta::Builder::new()
            .syntax(syntax)
            .configure(config.clone())
            .build_many(patterns)?;
        let mut all = Width::new();
        for p in patterns {
            match syntax::parse_with(p.as_ref(), &syntax) {
                Ok(h) => all.add(&h, 1),
                Err(_) => all.range(0, 0xff, u64::MAX),
            }
        }
        let width = all.states();
        Ok(BoundedRegex {
            plain,
            patterns: patterns.iter().map(|p| p.as_ref().into()).collect(),
            syntax,
            config,
            width,
            stepped: OnceLock::new(),
        })
    }

    /// Compiles one pattern over UTF-8 text as `regex::Regex` does with these size limits.
    pub fn for_text(
        pattern: &str,
        size_limit: usize,
        dfa_size_limit: usize,
    ) -> Result<Self, Box<meta::BuildError>> {
        let config = meta::Config::new()
            .nfa_size_limit(Some(size_limit))
            .hybrid_cache_capacity(dfa_size_limit);
        Self::new(&[pattern], syntax::Config::new(), config)
    }

    /// Steps a search of `len` bytes may take: bytes times the automaton states that can be
    /// visited for one byte.
    pub fn steps(&self, len: usize) -> u64 {
        self.width.saturating_mul(len as u64)
    }

    /// The plain engine.
    pub fn plain(&self) -> &meta::Regex {
        &self.plain
    }

    /// Heap size of the plain engine.
    pub fn memory_usage(&self) -> usize {
        self.plain.memory_usage() + self.patterns.iter().map(|p| p.len()).sum::<usize>()
    }

    /// True when a pattern matches somewhere in `haystack`.
    pub fn is_match(&self, haystack: &[u8], stop: StopFn<'_>) -> Result<bool, Stopped> {
        if self.steps(haystack.len()) <= DIRECT_STEPS {
            return Ok(self.plain.is_match(Input::new(haystack)));
        }
        let mut found = false;
        self.walk(haystack, stop, &mut |_, _| {
            found = true;
            true
        })?;
        Ok(found)
    }

    /// Calls `on` with the matches that do not overlap, from `from` on and in order, as
    /// `find_iter` of the plain engine gives them. Look-around sees the bytes in front of `from`.
    /// `config` must keep the match kind and the captures of its default.
    pub fn find_each(
        &self,
        haystack: &[u8],
        from: usize,
        stop: StopFn<'_>,
        on: &mut dyn FnMut(Range<usize>),
    ) -> Result<(), Stopped> {
        let mut long = None;
        let mut at = from;
        let mut last = None;
        while at <= haystack.len() {
            if at > from && stop() {
                return Err(Stopped);
            }
            let found = if self.steps(haystack.len() - at) <= DIRECT_STEPS {
                let input = Input::new(haystack).span(at..haystack.len());
                self.plain.find(input).map(|m| m.range())
            } else {
                let stepped = self.stepped().ok_or(Stopped)?;
                long.get_or_insert_with(|| stepped.search())
                    .leftmost(haystack, at, stop)?
            };
            let Some(m) = found else {
                break;
            };
            if m.is_empty() && last == Some(m.end) {
                at = m.end + 1;
                continue;
            }
            at = m.end;
            last = Some(m.end);
            on(m);
        }
        Ok(())
    }

    /// Start and length of a match in `haystack`: the leftmost one, or in a large haystack one
    /// near the first place where a match ends. `None` also for a match there that is longer
    /// than the plain engine may read, and always when `config` keeps no captures.
    pub fn find(
        &self,
        haystack: &[u8],
        stop: StopFn<'_>,
    ) -> Result<Option<(usize, usize)>, Stopped> {
        let mut input = Input::new(haystack);
        if self.steps(haystack.len()) > DIRECT_STEPS {
            let mut end = None;
            self.walk(haystack, stop, &mut |_, at| {
                end = Some(at);
                true
            })?;
            let Some(end) = end else {
                return Ok(None);
            };
            let near = usize::try_from(DIRECT_STEPS / self.width / 2).unwrap_or(usize::MAX);
            let to = end.saturating_add(near).min(haystack.len());
            input = input.span(end.saturating_sub(near)..to);
        }
        Ok(self.plain.find(input).map(|m| (m.start(), m.len())))
    }

    /// Adds every pattern that matches somewhere in `haystack` to `set`, which must have room
    /// for all patterns.
    pub fn which(
        &self,
        haystack: &[u8],
        set: &mut PatternSet,
        stop: StopFn<'_>,
    ) -> Result<(), Stopped> {
        if self.steps(haystack.len()) <= DIRECT_STEPS {
            self.plain
                .which_overlapping_matches(&Input::new(haystack), set);
            return Ok(());
        }
        self.walk(haystack, stop, &mut |p, _| {
            let _ = set.try_insert(p);
            set.is_full()
        })
    }

    /// Calls `on` with patterns that match and the end of the match, each pattern at least
    /// once, until it returns true.
    fn walk(&self, haystack: &[u8], stop: StopFn<'_>, on: OnMatch<'_>) -> Result<(), Stopped> {
        match self.stepped() {
            Some(s) => s.walk(haystack, stop, on),
            // The plain engine compiled the same patterns with the same limits, so this does
            // not happen; without an automaton there is no bounded way to an answer.
            None => Err(Stopped),
        }
    }

    fn stepped(&self) -> Option<&Stepped> {
        let stepped = self.stepped.get_or_init(|| {
            Stepped::new(&self.patterns, self.syntax, &self.config, self.width).map(Box::new)
        });
        stepped.as_deref()
    }
}

type OnMatch<'a> = &'a mut dyn FnMut(PatternID, usize) -> bool;

/// The automaton of a [`BoundedRegex`], walked by hand.
struct Stepped {
    nfa: NFA,
    dfa: Option<DFA>,
    block: usize,
    scratch: Mutex<Option<Box<Scratch>>>,
}

#[derive(Default)]
struct Scratch {
    cache: Option<dfa::Cache>,
    cur: Vec<StateID>,
    next: Vec<StateID>,
    stack: Vec<StateID>,
    seen: Vec<u32>,
    generation: u32,
    steps: u64,
    /// States in the order of preference, each with the start of its match.
    ahead: Vec<(StateID, usize)>,
    behind: Vec<(StateID, usize)>,
}

impl Scratch {
    fn bytes(&self) -> usize {
        self.cache.as_ref().map_or(0, dfa::Cache::memory_usage)
            + (self.ahead.capacity() + self.behind.capacity()) * size_of::<(StateID, usize)>()
            + (self.cur.capacity() + self.next.capacity() + self.stack.capacity())
                * size_of::<StateID>()
            + self.seen.capacity() * size_of::<u32>()
    }
}

impl Stepped {
    fn new(
        patterns: &[Box<str>],
        syntax: syntax::Config,
        config: &meta::Config,
        width: u64,
    ) -> Option<Stepped> {
        let nfa = thompson::Compiler::new()
            .syntax(syntax)
            .configure(
                thompson::Config::new()
                    .utf8(false)
                    .which_captures(WhichCaptures::None)
                    .nfa_size_limit(config.get_nfa_size_limit()),
            )
            .build_many(patterns)
            .ok()?;
        let dfa = DFA::builder()
            .configure(
                dfa::Config::new()
                    .match_kind(MatchKind::All)
                    .unicode_word_boundary(true)
                    .cache_capacity(config.get_hybrid_cache_capacity())
                    .skip_cache_capacity_check(true)
                    .minimum_cache_clear_count(Some(3))
                    .minimum_bytes_per_state(Some(10)),
            )
            .build_from_nfa(nfa.clone())
            .ok();
        let block = usize::try_from(STEPS_PER_ASK / width.max(1))
            .unwrap_or(MAX_BLOCK)
            .clamp(8, MAX_BLOCK);
        Some(Stepped {
            nfa,
            dfa,
            block,
            scratch: Mutex::new(None),
        })
    }

    fn walk(&self, haystack: &[u8], stop: StopFn<'_>, on: OnMatch<'_>) -> Result<(), Stopped> {
        let mut scratch = self.take_scratch();
        let r = match self.walk_dfa(haystack, 0, stop, on, &mut scratch) {
            Some(r) => r,
            None => self.walk_nfa(haystack, stop, on, &mut scratch),
        };
        self.keep_scratch(scratch);
        r
    }

    fn take_scratch(&self) -> Box<Scratch> {
        let kept = self.scratch.try_lock().ok().and_then(|mut s| s.take());
        kept.unwrap_or_default()
    }

    fn keep_scratch(&self, scratch: Box<Scratch>) {
        if scratch.bytes() <= KEEP_BYTES
            && let Ok(mut s) = self.scratch.try_lock()
        {
            *s = Some(scratch);
        }
    }

    fn search(&self) -> Search<'_> {
        Search {
            of: self,
            scratch: self.take_scratch(),
            dfa: self.dfa.is_some(),
        }
    }

    /// `None` when the lazy DFA cannot answer.
    fn walk_dfa(
        &self,
        haystack: &[u8],
        from: usize,
        stop: StopFn<'_>,
        on: OnMatch<'_>,
        scratch: &mut Scratch,
    ) -> Option<Result<(), Stopped>> {
        let dfa = self.dfa.as_ref()?;
        let cache = scratch.cache.get_or_insert_with(|| dfa.create_cache());
        cache.search_start(from);
        let r = Self::steps_dfa(dfa, cache, self.block, haystack, from, stop, on);
        cache.search_finish(haystack.len());
        r
    }

    fn steps_dfa(
        dfa: &DFA,
        cache: &mut dfa::Cache,
        block: usize,
        haystack: &[u8],
        from: usize,
        stop: StopFn<'_>,
        on: OnMatch<'_>,
    ) -> Option<Result<(), Stopped>> {
        let mut sid = {
            let input = Input::new(haystack).span(from..haystack.len());
            dfa.start_state_forward(cache, &input).ok()?
        };
        // An id names another state once the cache was cleared.
        let mut last: Option<(LazyStateID, usize)> = None;
        let mut report = |cache: &dfa::Cache, sid: LazyStateID, end: usize| {
            let at = Some((sid, cache.clear_count()));
            if last == at {
                return false;
            }
            last = at;
            (0..dfa.match_len(cache, sid)).any(|i| on(dfa.match_pattern(cache, sid, i), end))
        };
        for (i, part) in haystack[from..].chunks(block).enumerate() {
            let base = from + i * block;
            if i > 0 {
                if stop() {
                    return Some(Err(Stopped));
                }
                cache.search_update(base);
            }
            for (j, &b) in part.iter().enumerate() {
                sid = dfa.next_state(cache, sid, b).ok()?;
                if sid.is_tagged() {
                    if sid.is_match() {
                        if report(cache, sid, base + j) {
                            return Some(Ok(()));
                        }
                    } else if sid.is_dead() {
                        return Some(Ok(()));
                    } else if sid.is_quit() {
                        return None;
                    }
                }
            }
        }
        sid = dfa.next_eoi_state(cache, sid).ok()?;
        if sid.is_match() {
            report(cache, sid, haystack.len());
        }
        Some(Ok(()))
    }

    fn walk_nfa(
        &self,
        haystack: &[u8],
        stop: StopFn<'_>,
        on: OnMatch<'_>,
        s: &mut Scratch,
    ) -> Result<(), Stopped> {
        let nfa = &self.nfa;
        s.cur.clear();
        s.seen.resize(nfa.states().len(), 0);
        s.steps = 0;
        s.start();
        if s.follow(nfa, nfa.start_unanchored(), haystack, 0, on) {
            return Ok(());
        }
        std::mem::swap(&mut s.cur, &mut s.next);
        for (at, &b) in haystack.iter().enumerate() {
            if s.cur.is_empty() {
                return Ok(());
            }
            s.steps += s.cur.len() as u64;
            if s.steps >= STEPS_PER_ASK {
                s.steps = 0;
                if stop() {
                    return Err(Stopped);
                }
            }
            s.start();
            for i in 0..s.cur.len() {
                let to = match nfa.state(s.cur[i]) {
                    State::ByteRange { trans } => trans.matches_byte(b).then_some(trans.next),
                    State::Sparse(t) => t.matches_byte(b),
                    State::Dense(t) => t.matches_byte(b),
                    _ => None,
                };
                if let Some(to) = to
                    && s.follow(nfa, to, haystack, at + 1, on)
                {
                    return Ok(());
                }
            }
            std::mem::swap(&mut s.cur, &mut s.next);
        }
        Ok(())
    }
}

/// The searches of one haystack for matches one after the other.
struct Search<'a> {
    of: &'a Stepped,
    scratch: Box<Scratch>,
    /// The lazy DFA has answered every question so far.
    dfa: bool,
}

impl Drop for Search<'_> {
    fn drop(&mut self) {
        self.of.keep_scratch(std::mem::take(&mut self.scratch));
    }
}

impl Search<'_> {
    /// The leftmost match at `from` or later. The lazy DFA knows fast that there is none.
    fn leftmost(
        &mut self,
        haystack: &[u8],
        from: usize,
        stop: StopFn<'_>,
    ) -> Result<Option<Range<usize>>, Stopped> {
        if self.dfa {
            let mut any = false;
            let mut on = |_, _| {
                any = true;
                true
            };
            let r = self
                .of
                .walk_dfa(haystack, from, stop, &mut on, &mut self.scratch);
            self.dfa = r.is_some();
            if let Some(r) = r {
                r?;
                if !any {
                    return Ok(None);
                }
            }
        }
        self.scratch.leftmost(&self.of.nfa, haystack, from, stop)
    }
}

impl Scratch {
    /// Follows every way to a match at once. A way that started further left, or that the
    /// pattern prefers, comes first; a match ends all ways behind it.
    fn leftmost(
        &mut self,
        nfa: &NFA,
        haystack: &[u8],
        from: usize,
        stop: StopFn<'_>,
    ) -> Result<Option<Range<usize>>, Stopped> {
        let mut found = None;
        self.seen.resize(nfa.states().len(), 0);
        self.ahead.clear();
        self.start();
        for at in from..=haystack.len() {
            if found.is_none() {
                self.enter(nfa, nfa.start_anchored(), at, haystack, at);
            }
            std::mem::swap(&mut self.ahead, &mut self.behind);
            self.ahead.clear();
            if self.behind.is_empty() && found.is_some() {
                break;
            }
            self.steps += self.behind.len() as u64;
            if self.steps >= STEPS_PER_ASK {
                self.steps = 0;
                if stop() {
                    return Err(Stopped);
                }
            }
            self.start();
            for i in 0..self.behind.len() {
                let (id, start) = self.behind[i];
                let to = match nfa.state(id) {
                    State::Match { .. } => {
                        found = Some(start..at);
                        break;
                    }
                    _ if at == haystack.len() => None,
                    State::ByteRange { trans } => {
                        trans.matches_byte(haystack[at]).then_some(trans.next)
                    }
                    State::Sparse(t) => t.matches_byte(haystack[at]),
                    State::Dense(t) => t.matches_byte(haystack[at]),
                    _ => None,
                };
                if let Some(to) = to {
                    self.enter(nfa, to, start, haystack, at + 1);
                }
            }
        }
        Ok(found)
    }

    /// Adds the states reachable from `from` without reading a byte, the preferred ones first.
    fn enter(&mut self, nfa: &NFA, from: StateID, start: usize, haystack: &[u8], at: usize) {
        self.stack.push(from);
        while let Some(id) = self.stack.pop() {
            self.steps += 1;
            let seen = &mut self.seen[id.as_usize()];
            if *seen == self.generation {
                continue;
            }
            *seen = self.generation;
            match nfa.state(id) {
                State::ByteRange { .. }
                | State::Sparse(_)
                | State::Dense(_)
                | State::Match { .. } => self.ahead.push((id, start)),
                State::Look { look, next } => {
                    if nfa.look_matcher().matches(*look, haystack, at) {
                        self.stack.push(*next);
                    }
                }
                State::Union { alternates } => {
                    self.stack.extend(alternates.iter().rev().copied());
                }
                State::BinaryUnion { alt1, alt2 } => self.stack.extend([*alt2, *alt1]),
                State::Capture { next, .. } => self.stack.push(*next),
                State::Fail => {}
            }
        }
    }

    /// Starts the set of the next position.
    fn start(&mut self) {
        self.next.clear();
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.seen.fill(0);
            self.generation = 1;
        }
    }

    /// Adds the byte states reachable from `from` without reading a byte; true when `on` ends
    /// the search.
    fn follow(
        &mut self,
        nfa: &NFA,
        from: StateID,
        haystack: &[u8],
        at: usize,
        on: OnMatch<'_>,
    ) -> bool {
        self.stack.push(from);
        while let Some(id) = self.stack.pop() {
            self.steps += 1;
            let seen = &mut self.seen[id.as_usize()];
            if *seen == self.generation {
                continue;
            }
            *seen = self.generation;
            match nfa.state(id) {
                State::ByteRange { .. } | State::Sparse(_) | State::Dense(_) => self.next.push(id),
                State::Look { look, next } => {
                    if nfa.look_matcher().matches(*look, haystack, at) {
                        self.stack.push(*next);
                    }
                }
                State::Union { alternates } => self.stack.extend(alternates.iter().copied()),
                State::BinaryUnion { alt1, alt2 } => self.stack.extend([*alt1, *alt2]),
                State::Capture { next, .. } => self.stack.push(*next),
                State::Fail => {}
                State::Match { pattern_id } => {
                    if on(*pattern_id, at) {
                        self.stack.clear();
                        return true;
                    }
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    use super::*;

    fn regex<P: AsRef<str>>(patterns: &[P]) -> BoundedRegex {
        BoundedRegex::new(
            patterns,
            syntax::Config::new().utf8(false),
            meta::Config::new()
                .match_kind(MatchKind::All)
                .utf8_empty(false)
                .which_captures(WhichCaptures::None),
        )
        .unwrap()
    }

    fn set(re: &BoundedRegex, on: impl FnOnce(&mut PatternSet)) -> Vec<usize> {
        let mut s = PatternSet::new(re.patterns.len());
        on(&mut s);
        s.iter().map(|p| p.as_usize()).collect()
    }

    const PATTERNS: [&str; 24] = [
        "a.{3,9}b",
        "(?i)select\\s+[a-z]+",
        "^ab",
        "ab$",
        "(?m)^b$",
        "\\bab\\b",
        "\\Bab\\B",
        "(?-u:\\b)ab(?-u:\\b)",
        "\\b{start}a",
        "",
        "(?s).{40}",
        "a*",
        "\\w{3}\\s\\w{3}",
        "\u{e9}|\u{44f}+",
        "(?-u)\\xff[\\x80-\\xff]",
        "\\d+(?:,\\d+){2,5}",
        "(?s-u)a.{30}b",
        "\\z",
        "[^a]b",
        "(ab|ba){2,}",
        "\\p{Lu}",
        "(?-u)[^\\x00-\\x7f]$",
        "\\b\u{44f}",
        "x{0}b",
    ];

    fn random(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    #[test]
    fn every_way_gives_the_answer_of_the_plain_engine() {
        let atoms: [&[u8]; 14] = [
            b"a",
            b"b",
            b"ab",
            b"ba",
            b" ",
            b"\n",
            b"select x",
            b"1,2,3",
            b"\xff",
            b"\x80",
            "\u{e9}".as_bytes(),
            "\u{44f}".as_bytes(),
            b"Z",
            b"0",
        ];
        let all = regex(&PATTERNS);
        let stepped =
            |re: &BoundedRegex| Stepped::new(&re.patterns, re.syntax, &re.config, 1 << 14).unwrap();
        let all_stepped = stepped(&all);
        let single: Vec<_> = PATTERNS
            .iter()
            .map(|p| {
                let re = regex(&[p]);
                let s = stepped(&re);
                (re, s)
            })
            .collect();
        let mut seed = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..1500 {
            let mut h = Vec::new();
            for _ in 0..random(&mut seed) % 24 {
                h.extend_from_slice(atoms[(random(&mut seed) % atoms.len() as u64) as usize]);
            }
            let plain = set(&all, |s| {
                all.plain.which_overlapping_matches(&Input::new(&h), s);
            });
            let never = || false;
            let mut scratch = Scratch::default();
            let nfa = set(&all, |s| {
                all_stepped
                    .walk_nfa(&h, &never, &mut |p, _| !s.insert(p) && false, &mut scratch)
                    .unwrap();
            });
            assert_eq!(nfa, plain, "{h:?}");
            let both = set(&all, |s| {
                all_stepped
                    .walk(&h, &never, &mut |p, _| !s.insert(p) && false)
                    .unwrap();
            });
            assert_eq!(both, plain, "{h:?}");
            for (i, (re, s)) in single.iter().enumerate() {
                let want = re.plain.is_match(Input::new(&h));
                assert_eq!(plain.contains(&i), want, "{} {h:?}", PATTERNS[i]);
                let mut found = false;
                s.walk(&h, &never, &mut |_, _| {
                    found = true;
                    true
                })
                .unwrap();
                assert_eq!(found, want, "{} {h:?}", PATTERNS[i]);
            }
        }
    }

    /// Matches one after the other are those of the plain engine, with and without bytes in
    /// front of the place where the search begins.
    #[test]
    fn find_each_gives_the_matches_of_the_plain_engine() {
        let atoms: [&[u8]; 12] = [
            b"a", b"b", b"ab", b"ba", b" ", b"\n", b"1,2,3", b"\xff", b"\x80", b"Z", b"0", b"\\n",
        ];
        let patterns = [
            "a.{3,9}b",
            "a.{3,9}?b",
            "^ab",
            "ab$",
            "(?m)^b$",
            "\\bab\\b",
            "a|ab|abba",
            "abba|ab|a",
            "a(?:.*b)?",
            "a*",
            "a*?b",
            "(?:a|b)*?0",
            ".*[^ab]|[ab]",
            "\\d+(?:,\\d+){1,5}",
            "(?s).{5}",
            "\\xff[\\x80-\\xff]?",
            "\\b",
            "(ab|ba){2,}",
            "a+b+|b+a+",
            "b\\z",
        ];
        let res: Vec<_> = patterns
            .iter()
            .map(|p| {
                let syntax = syntax::Config::new().unicode(false).utf8(false);
                let config = meta::Config::new().utf8_empty(false);
                BoundedRegex::new(&[p], syntax, config).unwrap()
            })
            .collect();
        let never = || false;
        let mut seed = 0x517c_c1b7_2722_0a95;
        for round in 0..1500 {
            let mut h = Vec::new();
            for _ in 0..random(&mut seed) % 30 {
                h.extend_from_slice(atoms[(random(&mut seed) % atoms.len() as u64) as usize]);
            }
            let from = (random(&mut seed) % 4).min(h.len() as u64) as usize;
            for re in &res {
                let input = Input::new(&h).span(from..h.len());
                let want: Vec<_> = re.plain.find_iter(input).map(|m| m.range()).collect();
                let mut got = Vec::new();
                re.find_each(&h, from, &never, &mut |m| got.push(m))
                    .unwrap();
                assert_eq!(got, want, "{:?} {h:?} from {from}", re.patterns);
                // The same over the automaton that large haystacks use.
                let stepped = Stepped::new(&re.patterns, re.syntax, &re.config, 1 << 14).unwrap();
                let mut search = stepped.search();
                search.dfa &= round % 2 == 0;
                let first = search.leftmost(&h, from, &never).unwrap();
                assert_eq!(
                    first,
                    want.first().cloned(),
                    "{:?} {h:?} {from}",
                    re.patterns
                );
            }
        }
    }

    #[test]
    fn find_each_stops() {
        let syntax = syntax::Config::new().unicode(false).utf8(false);
        for (pattern, text) in [
            ("(?s)[aA].{8000}[cC]", "a"),
            // Every match looks at all that follows.
            (".*[^A-Z]|[A-Z]", "A"),
        ] {
            let re = BoundedRegex::new(&[pattern], syntax, meta::Config::new()).unwrap();
            let h = text.repeat(1024 * 1024);
            let start = Instant::now();
            let stop = || start.elapsed() > Duration::from_millis(20);
            let r = re.find_each(h.as_bytes(), 0, &stop, &mut |_| {});
            assert_eq!(r, Err(Stopped), "{pattern}");
            let t = start.elapsed();
            assert!(t < Duration::from_secs(5), "{pattern} took {t:?}");
        }
    }

    #[test]
    fn width_counts_repetitions() {
        let w = |p: &str| regex(&[p]).width;
        assert!(w("(?s-u)[aA].{14000}[cC]") >= 14_000);
        assert!(w("(?:a{100}){100}") >= 10_000);
        assert!(w("(?i)union\\s+select") < 64);
        assert!(w("a{5,}") >= 5);
    }

    /// The search ends soon after it is asked to, for a pattern with thousands of positions
    /// alive at every byte.
    #[test]
    fn a_wide_pattern_stops() {
        for (pattern, unit) in [
            ("(?s-u)[aA].{14000}[cC]", &b"a"[..]),
            ("(?s)\\ba.{3000}\\bc", "a \u{44f}".as_bytes()),
        ] {
            let re = regex(&[pattern]);
            let h: Vec<u8> = unit.iter().copied().cycle().take(1024 * 1024).collect();
            assert!(re.steps(h.len()) > DIRECT_STEPS);
            let start = Instant::now();
            let asked = Cell::new(0u32);
            let stop = || {
                asked.set(asked.get() + 1);
                start.elapsed() > Duration::from_millis(20)
            };
            assert_eq!(re.is_match(&h, &stop), Err(Stopped));
            let t = start.elapsed();
            println!("{pattern}: {t:?}, {} questions", asked.get());
            assert!(t < Duration::from_secs(5), "{pattern} took {t:?}");
        }
    }

    #[test]
    fn a_large_haystack_is_searched_to_its_end() {
        let re = regex(&["(?i)union\\s+select", "zz$", "[0-9]{40}"]);
        let mut h = b"the union of two sets ".repeat(20_000);
        h.extend_from_slice(b"UNION \t SELECT zz");
        assert!(re.steps(h.len()) > DIRECT_STEPS);
        let never = || false;
        assert_eq!(re.is_match(&h, &never), Ok(true));
        assert_eq!(set(&re, |s| re.which(&h, s, &never).unwrap()), [0, 1]);
        let one = BoundedRegex::new(
            &["(?i)union\\s+select"],
            syntax::Config::new().utf8(false),
            meta::Config::new(),
        )
        .unwrap();
        let at = h.len() - b"UNION \t SELECT zz".len();
        assert_eq!(one.find(&h, &never), Ok(Some((at, 14))));
    }
}
