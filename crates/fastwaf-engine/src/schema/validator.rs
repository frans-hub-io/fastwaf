//! Streaming schema validator (ADR-16, FW-R31, FW-R43, FW-R53, FW-R56).
//!
//! Driven by tokenizer [`Event`]s, it evaluates every schema that applies to the current value
//! as an *instance*: a value's instances live while the value is open (containers) and are
//! finalized when it ends, reporting their result to the instance that spawned them (a
//! property/item parent, or the `allOf`/`anyOf`/`oneOf`/`not` owner on the same value). The
//! instance count is bounded ([`ValidatorConfig::max_instances`]), so the work per token is
//! bounded and the whole pass is linear in the document. No tree is built: only values that an
//! `enum`/`const` with container literals or a `uniqueItems` needs are captured, within a byte
//! budget.
//!
//! Output: accept/reject, violations with JSON-pointer paths and the failing keyword (capped
//! list, full count), and the free-text set (§4.5): every string value except those constrained
//! by a schema that must hold (reached from the root through properties, items and `allOf`
//! only) whose `enum`/`const`/format/safe-pattern check passed. Values under
//! `additionalProperties` are always free text, as §4.5 states, even when the
//! `additionalProperties` schema constrains them.
//!
//! A value whose schema carries `x-fastwaf-skip-signatures` and must hold, and everything below
//! it (values and member names), stays in the set but is marked
//! ([`FreeTextField::skips_signatures`]): signatures skip it, virtual patches still see it.
//! `x-fastwaf-sensitive` marks values the same way ([`FreeTextField::is_sensitive`]).

use std::collections::HashSet;
use std::fmt::Write as _;

use smallvec::SmallVec;

use fastwaf_rules::ScanBudget;
use fastwaf_rules::bounded::{BoundedRegex, StopFn};

use super::compile::{CAdditional, CNode, Canon, CompiledSchemas, NodeKind, tbits};
use super::format::{FormatCheck, check_number, check_string};
use crate::decimal::Decimal;
use crate::json::{Event, JsonSink, SinkStop};

const NONE: u32 = u32::MAX;
const MAX_POINTER_BYTES: usize = 512;

/// Validator budgets and switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorConfig {
    /// Live schema instances at once (bounds `anyOf`/`oneOf` branching and nesting).
    pub max_instances: u32,
    /// Violations kept with their pointer (all are counted).
    pub max_violations: u32,
    /// Bytes of captured values for `uniqueItems` per document.
    pub unique_budget: usize,
    /// Record the free-text set.
    pub collect_free_text: bool,
    /// Type-aware scanning (FW-R43); when false every string is free text.
    pub type_aware: bool,
}

impl Default for ValidatorConfig {
    fn default() -> Self {
        ValidatorConfig {
            max_instances: 4096,
            max_violations: 32,
            unique_budget: 1024 * 1024,
            collect_free_text: true,
            type_aware: true,
        }
    }
}

/// One schema violation (FW-R56): where and which keyword. Never carries the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// JSON pointer (at most 512 bytes, cut at a character boundary).
    pub pointer: String,
    /// The failing keyword (`type`, `required`, `maxLength`, `anyOf`, ...).
    pub keyword: &'static str,
}

/// A validator budget ran out (`limit_exceeded`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidatorLimit {
    /// Too many live schema instances.
    Instances,
    /// The `uniqueItems` capture budget ran out.
    UniqueBudget,
    /// The request ran out of time ([`ValidatorSink::with_budget`]).
    Time,
}

impl ValidatorLimit {
    /// Stable code for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            ValidatorLimit::Instances => "schema.instances",
            ValidatorLimit::UniqueBudget => "schema.uniqueBudget",
            ValidatorLimit::Time => "schema.time",
        }
    }
}

/// Free-text strings with their JSON pointers, stored compactly: pointer segments are interned
/// once per occurrence, so memory is linear in the document. Object member names are kept as
/// well ([`FreeTextSet::names`], the `body.names` rule target).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FreeTextSet {
    nodes: Vec<(u32, u32, u32)>,
    segs: String,
    fields: Vec<(u32, u32, u32)>,
    text: String,
    names: Vec<(u32, u32, u32)>,
    skipped_fields: Vec<u32>,
    skipped_names: Vec<u32>,
    sensitive_fields: Vec<u32>,
}

/// One free-text field, or one object member name.
#[derive(Clone, Copy, Debug)]
pub struct FreeTextField<'a> {
    set: &'a FreeTextSet,
    index: usize,
    member: bool,
}

impl<'a> FreeTextField<'a> {
    fn entry(&self) -> (u32, u32, u32) {
        let list = if self.member {
            &self.set.names
        } else {
            &self.set.fields
        };
        list.get(self.index).copied().unwrap_or((NONE, 0, 0))
    }

    /// True when the field is under an `x-fastwaf-skip-signatures` schema: signatures do not
    /// scan it (virtual patches still do).
    pub fn skips_signatures(&self) -> bool {
        let list = if self.member {
            &self.set.skipped_names
        } else {
            &self.set.skipped_fields
        };
        list.binary_search(&(self.index as u32)).is_ok()
    }

    /// True when the field is under an `x-fastwaf-sensitive` schema: findings in it keep no
    /// payload snippet.
    pub fn is_sensitive(&self) -> bool {
        !self.member
            && self
                .set
                .sensitive_fields
                .binary_search(&(self.index as u32))
                .is_ok()
    }

    /// The path node of the field: fields with the same node have the same pointer.
    pub fn node(&self) -> u32 {
        self.entry().0
    }

    /// The string value (for a member name: the name itself).
    pub fn value(&self) -> &'a str {
        let (_, s, e) = self.entry();
        self.set.text.get(s as usize..e as usize).unwrap_or("")
    }

    /// The JSON pointer (escaped per RFC 6901); for a member name, the member's pointer.
    pub fn pointer(&self) -> String {
        let mut out = String::new();
        self.push_pointer(&mut out);
        out
    }

    /// Appends [`FreeTextField::pointer`] to `out` without allocating anything else.
    pub fn push_pointer(&self, out: &mut String) {
        self.push_pointer_within(out, usize::MAX);
    }

    /// Appends the first `max` bytes of the pointer to `out`.
    fn push_pointer_start(&self, out: &mut String, max: usize) {
        let mut segs: SmallVec<[u32; 16]> = SmallVec::new();
        let mut node = self.entry().0;
        while let Some(&(parent, _, _)) = self.set.nodes.get(node as usize) {
            segs.push(node);
            node = parent;
        }
        let end = out.len() + max;
        for node in segs.iter().rev() {
            if out.len() >= end {
                break;
            }
            let (_, s, e) = self.set.nodes[*node as usize];
            let seg = self.set.segs.get(s as usize..e as usize).unwrap_or("");
            out.push('/');
            out.push_str(&seg[..seg.floor_char_boundary(end - out.len())]);
        }
    }

    /// Appends the pointer to `out`; one longer than `max` bytes as about `max` bytes of its
    /// start and end with `…` between them. Returns the bytes of the whole pointer.
    pub(crate) fn push_pointer_within(&self, out: &mut String, max: usize) -> usize {
        let (leaf, _, _) = self.entry();
        let mut segs: SmallVec<[(u32, u32); 16]> = SmallVec::new();
        let mut whole = 0;
        let mut node = leaf;
        while node != NONE {
            let Some(&(parent, s, e)) = self.set.nodes.get(node as usize) else {
                break;
            };
            segs.push((s, e));
            whole += (e - s) as usize + 1;
            node = parent;
        }
        let seg = |&(s, e): &(u32, u32)| self.set.segs.get(s as usize..e as usize).unwrap_or("");
        if whole <= max {
            for x in segs.iter().rev() {
                out.push('/');
                out.push_str(seg(x));
            }
            return whole;
        }
        let mut room = max / 2;
        for x in segs.iter().rev() {
            if room == 0 {
                break;
            }
            let part = &seg(x)[..seg(x).floor_char_boundary(room - 1)];
            out.push('/');
            out.push_str(part);
            room = if part.len() < seg(x).len() {
                0
            } else {
                room - 1 - part.len()
            };
        }
        let mut tail: SmallVec<[&str; 16]> = SmallVec::new();
        let mut room = max / 2;
        for x in &segs {
            let part = seg(x);
            if part.len() >= room {
                tail.push(&part[part.ceil_char_boundary(part.len() - room)..]);
                break;
            }
            tail.extend([part, "/"]);
            room -= part.len() + 1;
        }
        out.push('…');
        out.extend(tail.iter().rev().copied());
        whole
    }
}

/// Writes the pointers of the fields of one request. Every field below a long key repeats that
/// key, so the pointers of a document can be many times larger than the document: once
/// [`PointerWriter::FULL_BYTES`] are written, a pointer over [`PointerWriter::SHORT`] bytes is
/// written as its start and its end with `…` between them.
#[derive(Clone, Debug)]
pub struct PointerWriter {
    left: usize,
}

impl Default for PointerWriter {
    fn default() -> Self {
        PointerWriter {
            left: Self::FULL_BYTES,
        }
    }
}

impl PointerWriter {
    /// Bytes of pointers written in full.
    pub const FULL_BYTES: usize = 16 * 1024 * 1024;
    /// Pointers up to this length are always written in full.
    pub const SHORT: usize = 256;

    /// Appends the pointer of `field` to `out`.
    pub fn push(&mut self, field: FreeTextField<'_>, out: &mut String) {
        let max = self.left.max(Self::SHORT);
        let whole = field.push_pointer_within(out, max);
        self.left = self.left.saturating_sub(whole);
    }
}

impl FreeTextSet {
    /// Number of fields.
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// Fields in document order.
    pub fn iter(&self) -> impl Iterator<Item = FreeTextField<'_>> {
        (0..self.fields.len()).map(move |index| FreeTextField {
            set: self,
            index,
            member: false,
        })
    }

    /// Object member names in document order (`value` is the name, `pointer` the member's
    /// pointer).
    pub fn names(&self) -> impl Iterator<Item = FreeTextField<'_>> {
        (0..self.names.len()).map(move |index| FreeTextField {
            set: self,
            index,
            member: true,
        })
    }

    /// Number of member names.
    pub fn names_len(&self) -> usize {
        self.names.len()
    }

    /// Total bytes of stored text (free-text values and member names).
    pub fn text_bytes(&self) -> usize {
        self.text.len()
    }

    /// Parent of top-level nodes (crate-internal builders).
    pub(crate) const ROOT: u32 = NONE;

    /// Adds a pointer node under `parent` (crate-internal builders, e.g. the XML parser).
    pub(crate) fn push_node(&mut self, parent: u32, seg: &str) -> u32 {
        self.add_node(parent, seg)
    }

    /// Adds a free-text field at `node`.
    pub(crate) fn push_field(&mut self, node: u32, value: &str) {
        self.add_field(node, value);
    }

    /// Adds a member name at `node`.
    pub(crate) fn push_name(&mut self, node: u32, name: &str) {
        self.add_name(node, name);
    }

    /// Appends the fields and member names of `other` under a new top-level pointer segment
    /// `seg` (the line index of an NDJSON body).
    pub(crate) fn append_under(&mut self, other: &FreeTextSet, seg: &str) {
        if other.fields.is_empty() && other.names.is_empty() {
            return;
        }
        let top = self.add_node(NONE, seg);
        let mut map: Vec<u32> = Vec::with_capacity(other.nodes.len());
        for &(parent, s, e) in &other.nodes {
            let parent = if parent == NONE {
                top
            } else {
                map.get(parent as usize).copied().unwrap_or(top)
            };
            let seg = other.segs.get(s as usize..e as usize).unwrap_or("");
            map.push(self.add_node(parent, seg));
        }
        let node = |n: u32| {
            if n == NONE {
                top
            } else {
                map.get(n as usize).copied().unwrap_or(top)
            }
        };
        let field_base = self.fields.len() as u32;
        let name_base = self.names.len() as u32;
        for &(n, s, e) in &other.fields {
            let v = other.text.get(s as usize..e as usize).unwrap_or("");
            self.add_field(node(n), v);
        }
        for &(n, s, e) in &other.names {
            let v = other.text.get(s as usize..e as usize).unwrap_or("");
            self.add_name(node(n), v);
        }
        self.skipped_fields
            .extend(other.skipped_fields.iter().map(|i| i + field_base));
        self.skipped_names
            .extend(other.skipped_names.iter().map(|i| i + name_base));
        self.sensitive_fields
            .extend(other.sensitive_fields.iter().map(|i| i + field_base));
    }

    /// Frees the values and the member names. When what is left takes more than `bytes`, only the
    /// fields of the first `count` nodes stay, with the first `name` bytes of their pointers.
    pub(crate) fn release_text(&mut self, bytes: usize, count: usize, name: usize) {
        const ENTRY: usize = size_of::<(u32, u32, u32)>();
        self.text = String::new();
        self.names = Vec::new();
        if self.segs.len() + ENTRY * (self.nodes.len() + self.fields.len()) <= bytes {
            return;
        }
        let mut seen = vec![0u64; self.nodes.len() / 64 + 1];
        let mut kept: Vec<(u32, u32, u32)> = Vec::new();
        for &(node, ..) in &self.fields {
            if kept.len() >= count {
                break;
            }
            // The root has the last bit.
            let bit = (node as usize).min(self.nodes.len());
            if seen[bit / 64] >> (bit % 64) & 1 == 0 {
                seen[bit / 64] |= 1 << (bit % 64);
                kept.push((node, 0, 0));
            }
        }
        self.fields = kept;
        self.skipped_fields = Vec::new();
        self.skipped_names = Vec::new();
        self.sensitive_fields = Vec::new();
        // A node comes after its parent, so the nodes up to the last one used are enough.
        let used = |&(n, ..): &(u32, u32, u32)| if n == NONE { 0 } else { n as usize + 1 };
        let nodes = self.fields.iter().map(used).max().unwrap_or(0);
        self.nodes.truncate(nodes);
        let segs = self.nodes.iter().map(|n| n.2 as usize).max().unwrap_or(0);
        if segs + ENTRY * nodes <= bytes {
            self.segs.truncate(segs);
            self.segs.shrink_to_fit();
            self.nodes.shrink_to_fit();
            return;
        }
        let mut free = FreeTextSet::default();
        let mut pointer = String::new();
        for f in self.iter() {
            pointer.clear();
            f.push_pointer_start(&mut pointer, name);
            let node = match pointer.strip_prefix('/') {
                Some(rest) => free.add_node(Self::ROOT, rest),
                None => Self::ROOT,
            };
            free.add_field(node, "");
        }
        *self = free;
    }

    fn add_node(&mut self, parent: u32, seg: &str) -> u32 {
        let s = self.segs.len() as u32;
        self.segs.push_str(seg);
        self.nodes.push((parent, s, self.segs.len() as u32));
        (self.nodes.len() - 1) as u32
    }

    fn add_marked_field(&mut self, node: u32, value: &str, skip: bool, sensitive: bool) {
        let index = self.fields.len() as u32;
        if skip {
            self.skipped_fields.push(index);
        }
        if sensitive {
            self.sensitive_fields.push(index);
        }
        self.add_field(node, value);
    }

    fn add_skipped_name(&mut self, node: u32, name: &str) {
        self.skipped_names.push(self.names.len() as u32);
        self.add_name(node, name);
    }

    fn add_field(&mut self, node: u32, value: &str) {
        let s = self.text.len() as u32;
        self.text.push_str(value);
        self.fields.push((node, s, self.text.len() as u32));
    }

    fn add_name(&mut self, node: u32, name: &str) {
        let s = self.text.len() as u32;
        self.text.push_str(name);
        self.names.push((node, s, self.text.len() as u32));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rel {
    Root,
    Child,
    AllOf,
    AnyOf,
    OneOf,
    Not,
}

#[derive(Clone, Copy, Debug)]
struct Pend {
    node: u32,
    parent: u32,
    rel: Rel,
    must_hold: bool,
    forced: bool,
}

type Subs = SmallVec<[(u32, Rel); 2]>;

struct Slot {
    node: u32,
    ext: Subs,
    ext_must: bool,
    int: Subs,
    must: bool,
    state: u8,
    inst: u32,
}

const SHADOW_PER_BRANCH: u32 = 16;
const SHADOW_TOTAL: usize = 64;

/// A violation inside an `anyOf`/`oneOf` branch that is not reported by itself: kept so that,
/// when no branch matches, the closest one can be named.
struct Shadow {
    branch: u32,
    pointer: String,
    keyword: &'static str,
}

/// The closest failing branch of a combinator so far: fewest violations, a discriminator
/// mismatch ranking last.
struct Best {
    rank: (bool, u32),
    decl: u32,
    entries: Vec<(String, &'static str)>,
}

struct Inst {
    node: u32,
    branch: u32,
    decl: u32,
    n_shadow: u32,
    disc_ptr: Option<String>,
    disc_bad: bool,
    best: Option<Box<Best>>,
    subs: Subs,
    must_hold: bool,
    forced: bool,
    ok: bool,
    any_ok: u16,
    one_ok: u16,
    not_child_ok: bool,
    str_constrained: bool,
    req_seen: SmallVec<[u64; 1]>,
    uniq: Option<HashSet<Canon>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VType {
    Null,
    Bool,
    Int,
    Num,
    Str,
    Arr,
    Obj,
}

enum Scalar<'a> {
    Str(&'a str),
    Num(Decimal),
    Bool(bool),
    Null,
}

impl Scalar<'_> {
    fn canon(&self) -> Canon {
        match self {
            Scalar::Str(s) => Canon::Str((*s).into()),
            Scalar::Num(d) => Canon::Num(d.clone()),
            Scalar::Bool(b) => Canon::Bool(*b),
            Scalar::Null => Canon::Null,
        }
    }
}

struct Frame {
    object: bool,
    inst_start: u32,
    inst_end: u32,
    count: u32,
    cap: bool,
    skip: bool,
    sensitive: bool,
}

enum CapNode {
    Arr(Vec<Canon>),
    Obj(Vec<(Box<str>, Canon)>, Option<Box<str>>),
}

struct Cap {
    budget: usize,
    weight: usize,
    overflow: bool,
    stack: Vec<CapNode>,
    done: Option<Canon>,
}

impl Cap {
    fn add(&mut self, c: Canon) {
        match self.stack.last_mut() {
            None => self.done = Some(c),
            Some(CapNode::Arr(v)) => v.push(c),
            Some(CapNode::Obj(v, key)) => {
                if let Some(k) = key.take() {
                    v.push((k, c));
                }
            }
        }
    }

    fn event(&mut self, ev: &Event<'_>) {
        if self.overflow || self.done.is_some() {
            return;
        }
        let num = match ev {
            Event::Number(n) => match Decimal::parse(n) {
                Some(d) => Some(d),
                None => {
                    self.overflow = true;
                    self.stack.clear();
                    return;
                }
            },
            _ => None,
        };
        let w = match ev {
            Event::String(s) | Event::Key(s) => s.len() + 8,
            Event::Number(_) => num.as_ref().map_or(0, Decimal::weight),
            Event::EndObject | Event::EndArray => 0,
            _ => 8,
        };
        self.weight = self.weight.saturating_add(w);
        if self.weight > self.budget {
            self.overflow = true;
            self.stack.clear();
            return;
        }
        match ev {
            Event::StartObject => self.stack.push(CapNode::Obj(Vec::new(), None)),
            Event::StartArray => self.stack.push(CapNode::Arr(Vec::new())),
            Event::Key(k) => {
                if let Some(CapNode::Obj(_, key)) = self.stack.last_mut() {
                    *key = Some((*k).into());
                }
            }
            Event::EndObject | Event::EndArray => {
                let c = match self.stack.pop() {
                    Some(CapNode::Obj(mut v, _)) => {
                        v.sort_by(|a, b| a.0.cmp(&b.0));
                        Canon::Obj(v)
                    }
                    Some(CapNode::Arr(v)) => Canon::Arr(v),
                    None => return,
                };
                self.add(c);
            }
            Event::String(s) => self.add(Canon::Str((*s).into())),
            Event::Number(_) => {
                if let Some(d) = num {
                    self.add(Canon::Num(d));
                }
            }
            Event::Bool(b) => self.add(Canon::Bool(*b)),
            Event::Null => self.add(Canon::Null),
        }
    }
}

struct Mark {
    before: usize,
    node: u32,
}

/// The state of one validation pass. It holds no reference to the schemas, so it can live in
/// a transaction across body chunks; [`ValidatorState::sink`] pairs it with the schemas.
pub struct ValidatorState {
    cfg: ValidatorConfig,
    has_schema: bool,
    insts: Vec<Inst>,
    frames: Vec<Frame>,
    pending: Vec<Pend>,
    slots: Vec<Slot>,
    slot_of: Vec<u32>,
    stamp: Vec<u32>,
    generation: u32,
    order: Vec<u32>,
    dfs: Vec<(u32, u32)>,
    caps: Vec<Cap>,
    path: String,
    marks: Vec<Mark>,
    violations: Vec<Violation>,
    violation_count: u32,
    shadows: Vec<Shadow>,
    free: FreeTextSet,
    root_ok: Option<bool>,
    complete: bool,
    limit: Option<ValidatorLimit>,
    unique_used: usize,
    len_cache: Option<u64>,
    value_forced: bool,
    work: usize,
}

/// A [`ValidatorState`] paired with its schemas; implements [`JsonSink`].
pub struct ValidatorSink<'a> {
    state: &'a mut ValidatorState,
    ctx: Ctx<'a>,
}

impl<'a> ValidatorSink<'a> {
    /// Ends the pass with [`ValidatorLimit::Time`] once the time of `budget` is over.
    pub fn with_budget(mut self, budget: &'a ScanBudget) -> Self {
        self.ctx.clock = Clock::Budget(budget);
        self
    }

    /// Ends the pass with [`ValidatorLimit::Time`] once `stop` is true.
    pub fn with_stop(mut self, stop: StopFn<'a>) -> Self {
        self.ctx.clock = Clock::Stop(stop);
        self
    }
}

/// The schemas of a pass and the time it may take.
#[derive(Clone, Copy)]
struct Ctx<'a> {
    schemas: &'a CompiledSchemas,
    clock: Clock<'a>,
}

#[derive(Clone, Copy)]
enum Clock<'a> {
    None,
    Budget(&'a ScanBudget),
    Stop(StopFn<'a>),
}

impl std::ops::Deref for Ctx<'_> {
    type Target = CompiledSchemas;

    fn deref(&self) -> &CompiledSchemas {
        self.schemas
    }
}

impl Ctx<'_> {
    /// Live schema instances visited between two looks at the time.
    const WORK_PER_LOOK: usize = 4096;

    fn is_over(&self) -> bool {
        match self.clock {
            Clock::None => false,
            Clock::Budget(b) => b.is_over(),
            Clock::Stop(stop) => stop(),
        }
    }

    /// Whether pattern `re` matches `text`; a search that runs out of time sets `limit`.
    fn is_match(&self, re: &BoundedRegex, text: &str, limit: &mut Option<ValidatorLimit>) -> bool {
        match re.is_match(text.as_bytes(), &|| self.is_over()) {
            Ok(found) => found,
            Err(_) => {
                *limit = Some(ValidatorLimit::Time);
                true
            }
        }
    }
}

fn type_matches(types: u8, vt: VType) -> bool {
    if types == 0 {
        return true;
    }
    let need = match vt {
        VType::Null => tbits::NULL,
        VType::Bool => tbits::BOOLEAN,
        VType::Int => tbits::INTEGER | tbits::NUMBER,
        VType::Num => tbits::NUMBER,
        VType::Str => tbits::STRING,
        VType::Arr => tbits::ARRAY,
        VType::Obj => tbits::OBJECT,
    };
    types & need != 0
}

/// Node evaluations one member name may cost in [`name_valid`].
const NAME_STEPS: u32 = 256;

/// Checks a member name against a `propertyNames` schema: the string keywords (`type`,
/// `minLength`, `maxLength`, `pattern`, `format`, `enum`, `const`) and the combinators
/// (`allOf`, `anyOf`, `oneOf`, `not`). Keywords for other types do not apply to a string. A
/// schema graph that needs more than [`NAME_STEPS`] evaluations or nests deeper than 32 levels
/// is not decided and accepts the name.
fn name_valid(s: &Ctx<'_>, node: u32, name: &str, limit: &mut Option<ValidatorLimit>) -> bool {
    let mut steps = NAME_STEPS;
    let mut chars: Option<u64> = None;
    name_ok(s, node, name, &mut chars, &mut steps, limit, 0)
}

fn name_ok(
    s: &Ctx<'_>,
    id: u32,
    name: &str,
    chars: &mut Option<u64>,
    steps: &mut u32,
    limit: &mut Option<ValidatorLimit>,
    depth: u32,
) -> bool {
    if depth > 32 || *steps == 0 {
        return true;
    }
    *steps -= 1;
    let Some(node) = s.node(id) else {
        return false;
    };
    match node.kind {
        NodeKind::True => return true,
        NodeKind::False => return false,
        NodeKind::Schema => {}
    }
    if !type_matches(node.types, VType::Str) {
        return false;
    }
    if node.min_len.is_some() || node.max_len.is_some() {
        let n = *chars.get_or_insert_with(|| name.chars().count() as u64);
        if node.min_len.is_some_and(|m| n < m) || node.max_len.is_some_and(|m| n > m) {
            return false;
        }
    }
    if let Some(p) = node.pattern
        && let Some(Some(re)) = s.regexes.get(p as usize)
        && !s.is_match(re, name, limit)
    {
        return false;
    }
    if let Some(f) = node.format
        && check_string(f, name) == FormatCheck::Invalid
    {
        return false;
    }
    if node
        .enum_set
        .as_ref()
        .is_some_and(|set| !set.contains(&Canon::Str(name.into())))
    {
        return false;
    }
    if node
        .const_val
        .as_ref()
        .is_some_and(|c| *c != Canon::Str(name.into()))
    {
        return false;
    }
    if !node
        .all_of
        .iter()
        .all(|c| name_ok(s, *c, name, chars, steps, limit, depth + 1))
    {
        return false;
    }
    if !node.any_of.is_empty()
        && !node
            .any_of
            .iter()
            .any(|c| name_ok(s, *c, name, chars, steps, limit, depth + 1))
    {
        return false;
    }
    if !node.one_of.is_empty() {
        let mut hits = 0;
        for c in &node.one_of {
            if name_ok(s, *c, name, chars, steps, limit, depth + 1) {
                hits += 1;
                if hits > 1 {
                    break;
                }
            }
        }
        if hits != 1 {
            return false;
        }
    }
    if let Some(c) = node.not
        && name_ok(s, c, name, chars, steps, limit, depth + 1)
    {
        return false;
    }
    true
}

fn escape_into(out: &mut String, seg: &str) {
    for c in seg.chars() {
        match c {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            c => out.push(c),
        }
    }
}

fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

impl ValidatorState {
    /// A pass against schema node `root` of the paired schemas; `None` validates nothing and
    /// only collects free text (unknown routes, undeclared bodies).
    pub fn new(root: Option<u32>, cfg: ValidatorConfig) -> Self {
        let mut pending = Vec::new();
        if let Some(r) = root {
            pending.push(Pend {
                node: r,
                parent: NONE,
                rel: Rel::Root,
                must_hold: true,
                forced: false,
            });
        }
        ValidatorState {
            cfg,
            has_schema: root.is_some(),
            insts: Vec::new(),
            frames: Vec::new(),
            pending,
            slots: Vec::new(),
            slot_of: Vec::new(),
            stamp: Vec::new(),
            generation: 0,
            order: Vec::new(),
            dfs: Vec::new(),
            caps: Vec::new(),
            path: String::new(),
            marks: Vec::new(),
            violations: Vec::new(),
            violation_count: 0,
            shadows: Vec::new(),
            free: FreeTextSet::default(),
            root_ok: None,
            complete: false,
            limit: None,
            unique_used: 0,
            len_cache: None,
            value_forced: false,
            work: 0,
        }
    }

    /// Pairs the state with the schemas it was created for.
    pub fn sink<'a>(&'a mut self, schemas: &'a CompiledSchemas) -> ValidatorSink<'a> {
        ValidatorSink {
            state: self,
            ctx: Ctx {
                schemas,
                clock: Clock::None,
            },
        }
    }

    /// `Some(valid)` once the root value ended.
    pub fn result(&self) -> Option<bool> {
        if !self.complete {
            return None;
        }
        Some(if self.has_schema {
            self.root_ok.unwrap_or(false)
        } else {
            true
        })
    }

    /// Recorded violations (at most `max_violations`).
    pub fn violations(&self) -> &[Violation] {
        &self.violations
    }

    /// All violations, including those not recorded.
    pub fn violation_count(&self) -> u32 {
        self.violation_count
    }

    /// The budget that ran out, if any.
    pub fn limit(&self) -> Option<ValidatorLimit> {
        self.limit
    }

    /// The free-text set.
    pub fn free_text(&self) -> &FreeTextSet {
        &self.free
    }

    /// Takes the free-text set.
    pub fn take_free_text(&mut self) -> FreeTextSet {
        std::mem::take(&mut self.free)
    }

    fn pointer_with(&self, extra: Option<&str>) -> String {
        let mut pointer = cut(&self.path, MAX_POINTER_BYTES);
        if let Some(e) = extra
            && pointer.len() < MAX_POINTER_BYTES
        {
            pointer.push('/');
            escape_into(&mut pointer, e);
            pointer = cut(&pointer, MAX_POINTER_BYTES);
        }
        pointer
    }

    fn record(&mut self, keyword: &'static str, extra: Option<&str>) {
        self.violation_count = self.violation_count.saturating_add(1);
        if self.violations.len() < self.cfg.max_violations as usize {
            let pointer = self.pointer_with(extra);
            self.violations.push(Violation { pointer, keyword });
        }
    }

    fn record_at(&mut self, keyword: &'static str, pointer: String) {
        self.violation_count = self.violation_count.saturating_add(1);
        if self.violations.len() < self.cfg.max_violations as usize {
            self.violations.push(Violation { pointer, keyword });
        }
    }

    /// Notes a violation of instance `i` that is not reported because the instance sits in an
    /// `anyOf`/`oneOf` branch, for the closest-branch report of the combinator.
    fn shadow(&mut self, i: usize, keyword: &'static str, extra: Option<&str>) {
        if self.insts.get(i).is_none_or(|x| x.branch == NONE) {
            return;
        }
        let pointer = self.pointer_with(extra);
        self.shadow_at(i, keyword, pointer);
    }

    fn shadow_at(&mut self, i: usize, keyword: &'static str, pointer: String) {
        let Some(branch) = self.insts.get(i).map(|x| x.branch) else {
            return;
        };
        let Some(b) = self.insts.get_mut(branch as usize) else {
            return;
        };
        b.n_shadow = b.n_shadow.saturating_add(1);
        if b.disc_ptr.as_deref() == Some(pointer.as_str()) {
            b.disc_bad = true;
        }
        if b.n_shadow > SHADOW_PER_BRANCH || self.shadows.len() >= SHADOW_TOTAL {
            return;
        }
        self.shadows.push(Shadow {
            branch,
            pointer,
            keyword,
        });
    }

    fn fail(&mut self, i: usize, keyword: &'static str) {
        let Some(inst) = self.insts.get_mut(i) else {
            return;
        };
        inst.ok = false;
        if inst.must_hold {
            self.record(keyword, None);
        } else {
            self.shadow(i, keyword, None);
        }
    }

    fn report(&mut self, parent: u32, rel: Rel, ok: bool) {
        if parent == NONE {
            self.root_ok = Some(ok);
            return;
        }
        let Some(p) = self.insts.get_mut(parent as usize) else {
            return;
        };
        match rel {
            Rel::Root => {}
            Rel::Child | Rel::AllOf => {
                if !ok {
                    p.ok = false;
                }
            }
            Rel::AnyOf => {
                if ok {
                    p.any_ok = p.any_ok.saturating_add(1);
                }
            }
            Rel::OneOf => {
                if ok {
                    p.one_ok = p.one_ok.saturating_add(1);
                }
            }
            Rel::Not => p.not_child_ok = ok,
        }
    }

    fn push_mark_key(&mut self, k: &str) {
        self.marks.push(Mark {
            before: self.path.len(),
            node: NONE,
        });
        self.path.push('/');
        escape_into(&mut self.path, k);
    }

    fn push_mark_index(&mut self, i: u32) {
        self.marks.push(Mark {
            before: self.path.len(),
            node: NONE,
        });
        let _ = write!(self.path, "/{i}");
    }

    fn pop_mark(&mut self) {
        if let Some(m) = self.marks.pop() {
            self.path.truncate(m.before);
        }
    }

    fn record_free_text(&mut self, value: &str, skip: bool, sensitive: bool) {
        let node = self.intern_path();
        self.free.add_marked_field(node, value, skip, sensitive);
    }

    fn record_name(&mut self, name: &str, skip: bool) {
        let node = self.intern_path();
        if skip {
            self.free.add_skipped_name(node, name);
        } else {
            self.free.add_name(node, name);
        }
    }

    fn intern_path(&mut self) -> u32 {
        let mut parent = NONE;
        for mi in 0..self.marks.len() {
            if self.marks[mi].node == NONE {
                let start = self.marks[mi].before + 1;
                let end = self.marks.get(mi + 1).map_or(self.path.len(), |m| m.before);
                let seg = self.path.get(start..end).unwrap_or("");
                let id = self.free.add_node(parent, seg);
                self.marks[mi].node = id;
            }
            parent = self.marks[mi].node;
        }
        parent
    }

    fn parent_has_unique(&self) -> bool {
        match self.frames.last() {
            Some(f) if !f.object => (f.inst_start..f.inst_end).any(|i| {
                self.insts
                    .get(i as usize)
                    .is_some_and(|x| x.uniq.is_some() && (x.ok || x.must_hold))
            }),
            _ => false,
        }
    }

    fn on_key(&mut self, s: &Ctx<'_>, k: &str) {
        let Some(f) = self.frames.last_mut() else {
            return;
        };
        f.count = f.count.saturating_add(1);
        let (start, end, skip) = (f.inst_start as usize, f.inst_end as usize, f.skip);
        self.push_mark_key(k);
        if self.cfg.collect_free_text {
            self.record_name(k, skip);
        }
        for i in start..end {
            let (node_id, live, must_hold, forced) = match self.insts.get(i) {
                Some(x) => (x.node, x.ok || x.must_hold, x.must_hold, x.forced),
                None => continue,
            };
            if !live {
                continue;
            }
            let Some(node) = s.node(node_id) else {
                continue;
            };
            if !node.has_object_kw {
                continue;
            }
            if let Ok(bit) = node.required.binary_search_by(|r| r.as_ref().cmp(k))
                && let Some(inst) = self.insts.get_mut(i)
                && let Some(word) = inst.req_seen.get_mut(bit / 64)
            {
                *word |= 1 << (bit % 64);
            }
            if let Some(pn) = node.property_names
                && !name_valid(s, pn, k, &mut self.limit)
            {
                self.fail(i, "propertyNames");
            }
            let mut matched = false;
            if let Ok(pi) = node.props.binary_search_by(|(n, _)| n.as_ref().cmp(k)) {
                self.pending.push(Pend {
                    node: node.props[pi].1,
                    parent: i as u32,
                    rel: Rel::Child,
                    must_hold,
                    forced,
                });
                matched = true;
            }
            for (re, child) in &node.pattern_props {
                if s.regexes
                    .get(*re as usize)
                    .and_then(Option::as_ref)
                    .is_some_and(|r| s.is_match(r, k, &mut self.limit))
                {
                    self.pending.push(Pend {
                        node: *child,
                        parent: i as u32,
                        rel: Rel::Child,
                        must_hold,
                        forced,
                    });
                    matched = true;
                }
            }
            if !matched {
                match node.additional {
                    CAdditional::Allow => {}
                    CAdditional::Deny => self.fail(i, "additionalProperties"),
                    CAdditional::Schema(c) => self.pending.push(Pend {
                        node: c,
                        parent: i as u32,
                        rel: Rel::Child,
                        must_hold,
                        forced: true,
                    }),
                }
            }
        }
    }

    fn slot_for(&mut self, node: u32) -> u32 {
        let n = node as usize;
        if n >= self.stamp.len() {
            self.stamp.resize(n + 1, 0);
            self.slot_of.resize(n + 1, 0);
        }
        if self.stamp[n] == self.generation {
            return self.slot_of[n];
        }
        self.stamp[n] = self.generation;
        let id = self.slots.len() as u32;
        self.slot_of[n] = id;
        self.slots.push(Slot {
            node,
            ext: Subs::new(),
            ext_must: false,
            int: Subs::new(),
            must: false,
            state: 0,
            inst: NONE,
        });
        id
    }

    /// Creates the instances for a value that is starting. Every schema node reachable from
    /// the pending requests through combinators gets at most one instance per value, shared by
    /// all requesters, so the instance count per value is bounded by the schema, not by the
    /// branching of `anyOf`/`oneOf` across nesting levels.
    fn expand(&mut self, s: &Ctx<'_>, vt: VType, scalar: Option<&Scalar<'_>>) {
        self.len_cache = None;
        self.value_forced = false;
        if self.pending.is_empty() {
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.stamp.iter_mut().for_each(|x| *x = 0);
            self.generation = 1;
        }
        self.slots.clear();
        self.order.clear();
        let pending = std::mem::take(&mut self.pending);
        let forced = pending.iter().any(|p| p.forced);
        self.value_forced = forced;
        let mut roots: SmallVec<[u32; 8]> = SmallVec::new();
        for p in &pending {
            let si = self.slot_for(p.node);
            let slot = &mut self.slots[si as usize];
            slot.ext.push((p.parent, p.rel));
            slot.ext_must |= p.must_hold;
            if !roots.contains(&si) {
                roots.push(si);
            }
        }
        self.pending = pending;
        self.pending.clear();
        for &root in &roots {
            if self.slots[root as usize].state != 0 {
                continue;
            }
            self.slots[root as usize].state = 1;
            self.dfs.clear();
            self.dfs.push((root, 0));
            while let Some(&(si, ci)) = self.dfs.last() {
                let node_id = self.slots[si as usize].node;
                let child = s.node(node_id).and_then(|n| {
                    let a = n.all_of.len();
                    let b = a + n.any_of.len();
                    let c = b + n.one_of.len();
                    let ci = ci as usize;
                    if ci < a {
                        Some((n.all_of[ci], Rel::AllOf))
                    } else if ci < b {
                        Some((n.any_of[ci - a], Rel::AnyOf))
                    } else if ci < c {
                        Some((n.one_of[ci - b], Rel::OneOf))
                    } else if ci == c {
                        n.not.map(|x| (x, Rel::Not))
                    } else {
                        None
                    }
                });
                if let Some(top) = self.dfs.last_mut() {
                    top.1 += 1;
                }
                match child {
                    Some((kid, rel)) => {
                        let ki = self.slot_for(kid);
                        if self.slots[ki as usize].state == 1 {
                            continue;
                        }
                        self.slots[ki as usize].int.push((si, rel));
                        if self.slots[ki as usize].state == 0 {
                            self.slots[ki as usize].state = 1;
                            self.dfs.push((ki, 0));
                        }
                    }
                    None => {
                        let exhausted = s.node(node_id).is_none_or(|n| {
                            ci as usize > n.all_of.len() + n.any_of.len() + n.one_of.len()
                        });
                        if exhausted {
                            self.slots[si as usize].state = 2;
                            self.order.push(si);
                            self.dfs.pop();
                        }
                    }
                }
            }
        }
        let order = std::mem::take(&mut self.order);
        for &si in order.iter().rev() {
            let must = {
                let slot = &self.slots[si as usize];
                slot.ext_must
                    || slot
                        .int
                        .iter()
                        .any(|(p, rel)| *rel == Rel::AllOf && self.slots[*p as usize].must)
            };
            self.slots[si as usize].must = must;
            let node_id = self.slots[si as usize].node;
            let Some(node) = s.node(node_id) else {
                continue;
            };
            if node.kind != NodeKind::Schema {
                continue;
            }
            if self.insts.len() >= self.cfg.max_instances as usize {
                self.limit = Some(ValidatorLimit::Instances);
                self.order = order;
                return;
            }
            let mut subs = self.slots[si as usize].ext.clone();
            for (p, rel) in self.slots[si as usize].int.iter() {
                subs.push((self.slots[*p as usize].inst, *rel));
            }
            let idx = self.insts.len();
            self.slots[si as usize].inst = idx as u32;
            let mut branch = NONE;
            let mut decl = 0;
            let mut disc_ptr = None;
            for (p, rel) in &subs {
                match rel {
                    Rel::AnyOf | Rel::OneOf => {
                        branch = idx as u32;
                        let owner = self.insts.get(*p as usize).and_then(|x| s.node(x.node));
                        decl = owner
                            .and_then(|n| {
                                let list = if *rel == Rel::AnyOf {
                                    &n.any_of
                                } else {
                                    &n.one_of
                                };
                                list.iter().position(|x| *x == node_id)
                            })
                            .unwrap_or(0) as u32;
                        disc_ptr = owner.and_then(|n| n.discriminator.as_deref()).map(|name| {
                            let mut ptr = cut(&self.path, MAX_POINTER_BYTES);
                            ptr.push('/');
                            escape_into(&mut ptr, name);
                            cut(&ptr, MAX_POINTER_BYTES)
                        });
                        break;
                    }
                    Rel::Child | Rel::AllOf if branch == NONE => {
                        branch = self.insts.get(*p as usize).map_or(NONE, |x| x.branch);
                    }
                    _ => {}
                }
            }
            self.insts.push(Inst {
                node: node_id,
                branch,
                decl,
                n_shadow: 0,
                disc_ptr,
                disc_bad: false,
                best: None,
                subs,
                must_hold: must,
                forced,
                ok: true,
                any_ok: 0,
                one_ok: 0,
                not_child_ok: false,
                str_constrained: false,
                req_seen: SmallVec::new(),
                uniq: None,
            });
            self.eval_start(s, idx, vt, scalar);
        }
        for &si in order.iter().rev() {
            let node_id = self.slots[si as usize].node;
            let ok = match s.node(node_id).map(|n| n.kind) {
                Some(NodeKind::Schema) => continue,
                Some(NodeKind::True) => true,
                Some(NodeKind::False) | None => false,
            };
            if !ok && self.slots[si as usize].must {
                self.record("false", None);
            }
            let mut subs = self.slots[si as usize].ext.clone();
            for (p, rel) in self.slots[si as usize].int.iter() {
                subs.push((self.slots[*p as usize].inst, *rel));
            }
            for (parent, rel) in subs {
                self.report(parent, rel, ok);
            }
        }
        self.order = order;
    }

    fn eval_start(&mut self, s: &Ctx<'_>, i: usize, vt: VType, scalar: Option<&Scalar<'_>>) {
        let Some(node) = self.insts.get(i).and_then(|x| s.node(x.node)) else {
            return;
        };
        if !type_matches(node.types, vt) {
            self.fail(i, "type");
        }
        match scalar {
            Some(sc @ Scalar::Str(v)) => {
                let mut constraint_ok = true;
                if node.min_len.is_some() || node.max_len.is_some() {
                    let n = *self
                        .len_cache
                        .get_or_insert_with(|| v.chars().count() as u64);
                    if node.min_len.is_some_and(|m| n < m) {
                        self.fail(i, "minLength");
                    }
                    if node.max_len.is_some_and(|m| n > m) {
                        self.fail(i, "maxLength");
                    }
                }
                if let Some(p) = node.pattern
                    && let Some(Some(re)) = s.regexes.get(p as usize)
                    && !s.is_match(re, v, &mut self.limit)
                {
                    self.fail(i, "pattern");
                }
                if let Some(f) = node.format {
                    match check_string(f, v) {
                        FormatCheck::Valid => {}
                        FormatCheck::Invalid => self.fail(i, "format"),
                        FormatCheck::Annotation(ok) => constraint_ok = ok,
                    }
                }
                self.check_literals(s, i, Some(sc));
                let string_typed = node.types == 0 || node.types & tbits::STRING != 0;
                if let Some(inst) = self.insts.get_mut(i) {
                    inst.str_constrained =
                        node.string_constrained && inst.ok && constraint_ok && string_typed;
                }
            }
            Some(sc @ Scalar::Num(d)) => {
                if let Some((m, excl)) = &node.minimum {
                    if *excl && d <= m {
                        self.fail(i, "exclusiveMinimum");
                    } else if !*excl && d < m {
                        self.fail(i, "minimum");
                    }
                }
                if let Some((m, excl)) = &node.maximum {
                    if *excl && d >= m {
                        self.fail(i, "exclusiveMaximum");
                    } else if !*excl && d > m {
                        self.fail(i, "maximum");
                    }
                }
                if let Some(m) = &node.multiple_of
                    && !d.is_multiple_of(m)
                {
                    self.fail(i, "multipleOf");
                }
                if let Some(f) = node.format
                    && check_number(f, d) == Some(false)
                {
                    self.fail(i, "format");
                }
                self.check_literals(s, i, Some(sc));
            }
            Some(sc) => self.check_literals(s, i, Some(sc)),
            None => {
                if vt == VType::Obj && !node.required.is_empty() {
                    let words = node.required.len().div_ceil(64);
                    if let Some(inst) = self.insts.get_mut(i) {
                        inst.req_seen = SmallVec::from_elem(0, words);
                    }
                }
                if vt == VType::Arr
                    && node.unique
                    && let Some(inst) = self.insts.get_mut(i)
                {
                    inst.uniq = Some(HashSet::new());
                }
            }
        }
    }

    fn check_literals(&mut self, s: &Ctx<'_>, i: usize, scalar: Option<&Scalar<'_>>) {
        let Some(node) = self.insts.get(i).and_then(|x| s.node(x.node)) else {
            return;
        };
        if node.enum_set.is_none() && node.const_val.is_none() {
            return;
        }
        let canon = scalar.map(Scalar::canon);
        if let Some(set) = &node.enum_set
            && !canon.as_ref().is_some_and(|c| set.contains(c))
        {
            self.fail(i, "enum");
        }
        if let Some(c) = &node.const_val
            && canon.as_ref() != Some(c)
        {
            self.fail(i, "const");
        }
    }

    fn start_value(&mut self, s: &Ctx<'_>, vt: VType, scalar: Option<Scalar<'_>>) {
        if self.complete {
            return;
        }
        let (parent_skip, parent_sensitive) = self
            .frames
            .last()
            .map_or((false, false), |f| (f.skip, f.sensitive));
        if let Some(f) = self.frames.last_mut()
            && !f.object
        {
            let idx = f.count;
            f.count = f.count.saturating_add(1);
            let (start, end) = (f.inst_start as usize, f.inst_end as usize);
            self.push_mark_index(idx);
            for i in start..end {
                let Some(inst) = self.insts.get(i) else {
                    continue;
                };
                if !(inst.ok || inst.must_hold) {
                    continue;
                }
                let Some(node) = s.node(inst.node) else {
                    continue;
                };
                if !node.has_array_kw {
                    continue;
                }
                let child = node.prefix.get(idx as usize).copied().or(node.items);
                if let Some(c) = child {
                    self.pending.push(Pend {
                        node: c,
                        parent: i as u32,
                        rel: Rel::Child,
                        must_hold: inst.must_hold,
                        forced: inst.forced,
                    });
                }
            }
        }
        let start = self.insts.len();
        self.expand(s, vt, scalar.as_ref());
        if self.limit.is_some() {
            return;
        }
        let marked = |f: fn(&CNode) -> bool| {
            self.insts[start..]
                .iter()
                .any(|x| x.must_hold && s.node(x.node).is_some_and(f))
        };
        let skip = parent_skip || marked(|n| n.skip_signatures);
        let sensitive = parent_sensitive || marked(|n| n.sensitive);
        if let Some(Scalar::Str(v)) = &scalar
            && self.cfg.collect_free_text
        {
            let constrained = self.cfg.type_aware
                && !self.value_forced
                && self.insts[start..]
                    .iter()
                    .any(|x| x.must_hold && x.str_constrained);
            if !constrained {
                self.record_free_text(v, skip, sensitive);
            }
        }
        match vt {
            VType::Obj | VType::Arr => {
                let unique = self.parent_has_unique();
                let lit = self.insts[start..]
                    .iter()
                    .filter_map(|x| s.node(x.node))
                    .map(|n| n.lit_budget)
                    .max()
                    .unwrap_or(0);
                let cap = unique || lit > 0;
                if cap {
                    let budget = if unique {
                        self.cfg.unique_budget.saturating_sub(self.unique_used)
                    } else {
                        lit
                    };
                    let mut c = Cap {
                        budget,
                        weight: 0,
                        overflow: false,
                        stack: Vec::new(),
                        done: None,
                    };
                    c.event(if vt == VType::Obj {
                        &Event::StartObject
                    } else {
                        &Event::StartArray
                    });
                    self.caps.push(c);
                }
                self.frames.push(Frame {
                    object: vt == VType::Obj,
                    inst_start: start as u32,
                    inst_end: self.insts.len() as u32,
                    count: 0,
                    cap,
                    skip,
                    sensitive,
                });
            }
            _ => {
                let canon = if self.parent_has_unique() {
                    scalar.as_ref().map(Scalar::canon)
                } else {
                    None
                };
                self.finish_value(s, start, canon);
            }
        }
    }

    fn end_container(&mut self, s: &Ctx<'_>) {
        let Some(f) = self.frames.pop() else {
            return;
        };
        let canon = if f.cap {
            self.caps
                .pop()
                .and_then(|c| if c.overflow { None } else { c.done })
        } else {
            None
        };
        for i in f.inst_start as usize..f.inst_end as usize {
            let Some(node) = self.insts.get(i).and_then(|x| s.node(x.node)) else {
                continue;
            };
            let n = u64::from(f.count);
            if f.object {
                if node.min_props.is_some_and(|m| n < m) {
                    self.fail(i, "minProperties");
                }
                if node.max_props.is_some_and(|m| n > m) {
                    self.fail(i, "maxProperties");
                }
                for (bit, name) in node.required.iter().enumerate() {
                    let seen = self
                        .insts
                        .get(i)
                        .and_then(|x| x.req_seen.get(bit / 64))
                        .is_some_and(|w| w & (1 << (bit % 64)) != 0);
                    if !seen && let Some(inst) = self.insts.get_mut(i) {
                        inst.ok = false;
                        if inst.must_hold {
                            self.record("required", Some(name));
                        } else {
                            self.shadow(i, "required", Some(name));
                        }
                    }
                }
            } else {
                if node.min_items.is_some_and(|m| n < m) {
                    self.fail(i, "minItems");
                }
                if node.max_items.is_some_and(|m| n > m) {
                    self.fail(i, "maxItems");
                }
            }
            if let Some(set) = &node.enum_set
                && !canon.as_ref().is_some_and(|c| set.contains(c))
            {
                self.fail(i, "enum");
            }
            if let Some(c) = &node.const_val
                && canon.as_ref() != Some(c)
            {
                self.fail(i, "const");
            }
        }
        let unique_needed = self.parent_has_unique();
        if unique_needed && canon.is_none() {
            self.limit = Some(ValidatorLimit::UniqueBudget);
            return;
        }
        self.finish_value(s, f.inst_start as usize, canon);
    }

    /// A branch of an `anyOf`/`oneOf` ended: its notes are taken, and when it failed it becomes
    /// the closest branch of its combinators if it has fewer violations (a discriminator
    /// mismatch ranks after every other failure; ties keep the branch declared first).
    fn close_branch(&mut self, i: usize, fin: bool, subs: &Subs) {
        let mut mine = Vec::new();
        if !self.shadows.is_empty() {
            let (m, rest): (Vec<Shadow>, Vec<Shadow>) = std::mem::take(&mut self.shadows)
                .into_iter()
                .partition(|x| x.branch == i as u32);
            self.shadows = rest;
            mine = m;
        }
        if fin {
            return;
        }
        let Some(inst) = self.insts.get(i) else {
            return;
        };
        let rank = (inst.disc_bad, inst.n_shadow);
        let decl = inst.decl;
        for (parent, rel) in subs {
            if !matches!(rel, Rel::AnyOf | Rel::OneOf) {
                continue;
            }
            let Some(p) = self.insts.get_mut(*parent as usize) else {
                continue;
            };
            let better = p
                .best
                .as_ref()
                .is_none_or(|b| rank < b.rank || (rank == b.rank && decl < b.decl));
            if better {
                p.best = Some(Box::new(Best {
                    rank,
                    decl,
                    entries: mine
                        .iter()
                        .map(|x| (x.pointer.clone(), x.keyword))
                        .collect(),
                }));
            }
        }
    }

    fn finish_value(&mut self, s: &Ctx<'_>, start: usize, canon: Option<Canon>) {
        if let Some(pf) = self.frames.last()
            && !pf.object
        {
            let (ps, pe) = (pf.inst_start as usize, pf.inst_end as usize);
            for i in ps..pe {
                let wants = self
                    .insts
                    .get(i)
                    .is_some_and(|x| x.uniq.is_some() && (x.ok || x.must_hold));
                if !wants {
                    continue;
                }
                let Some(c) = canon.as_ref() else {
                    self.limit = Some(ValidatorLimit::UniqueBudget);
                    return;
                };
                self.unique_used = self.unique_used.saturating_add(c.weight());
                if self.unique_used > self.cfg.unique_budget {
                    self.limit = Some(ValidatorLimit::UniqueBudget);
                    return;
                }
                let dup = self
                    .insts
                    .get_mut(i)
                    .and_then(|x| x.uniq.as_mut())
                    .is_some_and(|set| !set.insert(c.clone()));
                if dup {
                    self.fail(i, "uniqueItems");
                }
            }
        }
        let mut i = self.insts.len();
        while i > start {
            i -= 1;
            let (node_id, ok, any_ok, one_ok, not_ok, must_hold) = {
                let x = &self.insts[i];
                (
                    x.node,
                    x.ok,
                    x.any_ok,
                    x.one_ok,
                    x.not_child_ok,
                    x.must_hold,
                )
            };
            let mut fin = ok;
            let mut kw: Option<&'static str> = None;
            if let Some(node) = s.node(node_id) {
                if fin && !node.any_of.is_empty() && any_ok == 0 {
                    fin = false;
                    kw = Some("anyOf");
                }
                if fin && !node.one_of.is_empty() && one_ok != 1 {
                    fin = false;
                    kw = Some("oneOf");
                }
                if fin && node.not.is_some() && not_ok {
                    fin = false;
                    kw = Some("not");
                }
            }
            if let Some(kw) = kw {
                let best = self.insts[i].best.take();
                if must_hold {
                    self.record(kw, None);
                    for (pointer, keyword) in best.into_iter().flat_map(|b| b.entries) {
                        self.record_at(keyword, pointer);
                    }
                } else if self.insts[i].branch != NONE {
                    self.shadow(i, kw, None);
                    for (pointer, keyword) in best.into_iter().flat_map(|b| b.entries) {
                        self.shadow_at(i, keyword, pointer);
                    }
                }
            }
            let subs = std::mem::take(&mut self.insts[i].subs);
            if self.insts[i].branch == i as u32 {
                self.close_branch(i, fin, &subs);
            }
            for (parent, rel) in subs {
                self.report(parent, rel, fin);
            }
        }
        self.insts.truncate(start);
        if self.frames.is_empty() {
            self.complete = true;
        } else {
            self.pop_mark();
        }
    }
}

/// Whether a number with an exponent is larger than every finite double. Such a number is no
/// integer: parsers read it as infinity, or build a number with that many digits.
fn exceeds_double(n: &str) -> bool {
    n.contains(['e', 'E']) && n.parse::<f64>().is_ok_and(f64::is_infinite)
}

impl JsonSink for ValidatorSink<'_> {
    fn event(&mut self, ev: Event<'_>) -> Result<(), SinkStop> {
        let st = &mut *self.state;
        let s = &self.ctx;
        if st.limit.is_some() {
            return Err(SinkStop);
        }
        st.work += 1 + st.insts.len();
        if st.work >= Ctx::WORK_PER_LOOK {
            st.work = 0;
            if s.is_over() {
                st.limit = Some(ValidatorLimit::Time);
                return Err(SinkStop);
            }
        }
        for c in st.caps.iter_mut() {
            c.event(&ev);
        }
        match ev {
            Event::Key(k) => {
                st.work += k.len() / 16;
                st.on_key(s, k);
            }
            Event::StartObject => st.start_value(s, VType::Obj, None),
            Event::StartArray => st.start_value(s, VType::Arr, None),
            Event::EndObject | Event::EndArray => st.end_container(s),
            Event::String(v) => {
                st.work += v.len() / 16;
                st.start_value(s, VType::Str, Some(Scalar::Str(v)));
            }
            Event::Number(n) => match Decimal::parse(n) {
                Some(d) => {
                    let vt = if d.is_integer() && !exceeds_double(n) {
                        VType::Int
                    } else {
                        VType::Num
                    };
                    st.start_value(s, vt, Some(Scalar::Num(d)));
                }
                None => st.start_value(s, VType::Str, Some(Scalar::Str(n))),
            },
            Event::Bool(b) => st.start_value(s, VType::Bool, Some(Scalar::Bool(b))),
            Event::Null => st.start_value(s, VType::Null, Some(Scalar::Null)),
        }
        if st.limit.is_some() {
            Err(SinkStop)
        } else {
            Ok(())
        }
    }
}

/// A small JSON value built from decoded parameters or form fields, fed to the validator as
/// tokens. Depth is at most 3 by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PVal {
    /// `null`.
    Null,
    /// Boolean.
    Bool(bool),
    /// Number in JSON syntax.
    Num(String),
    /// String.
    Str(String),
    /// Array.
    Arr(Vec<PVal>),
    /// Object (keys unique).
    Obj(Vec<(String, PVal)>),
}

/// Feeds a [`PVal`] to a sink as tokens.
pub fn emit_pval(v: &PVal, sink: &mut dyn JsonSink) -> Result<(), SinkStop> {
    emit_at(v, sink, 0)
}

fn emit_at(v: &PVal, sink: &mut dyn JsonSink, depth: u32) -> Result<(), SinkStop> {
    if depth > 8 {
        return Err(SinkStop);
    }
    match v {
        PVal::Null => sink.event(Event::Null),
        PVal::Bool(b) => sink.event(Event::Bool(*b)),
        PVal::Num(n) => sink.event(Event::Number(n)),
        PVal::Str(s) => sink.event(Event::String(s)),
        PVal::Arr(items) => {
            sink.event(Event::StartArray)?;
            for i in items {
                emit_at(i, sink, depth + 1)?;
            }
            sink.event(Event::EndArray)
        }
        PVal::Obj(props) => {
            sink.event(Event::StartObject)?;
            for (k, val) in props {
                sink.event(Event::Key(k))?;
                emit_at(val, sink, depth + 1)?;
            }
            sink.event(Event::EndObject)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pointers(set: &FreeTextSet, max: usize) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for f in set.iter() {
            let p = f.pointer();
            let p = p[..p.floor_char_boundary(max)].to_owned();
            if !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    #[test]
    fn freed_text_leaves_the_first_names() {
        for (keys, key_len, count) in [(3, 5, 8), (5_000, 5, 8), (50, 4_000, 8), (5_000, 5, 90)] {
            let mut set = FreeTextSet::default();
            let list = set.push_node(FreeTextSet::ROOT, "list");
            for i in 0..keys {
                let name = format!("{}{i:04}", "k".repeat(key_len));
                let node = set.push_node(list, &name);
                set.push_field(node, "first");
                set.push_field(node, "second");
                set.push_name(node, &name);
            }
            let mut want = pointers(&set, 1024);
            set.release_text(16 * 1024, count, 1024);
            want.truncate(count);
            let mut have = pointers(&set, 1024);
            have.truncate(count);
            assert_eq!(have, want, "{keys} keys of {key_len}");
            assert!(set.iter().all(|f| f.value().is_empty()));
            assert!(set.text_bytes() == 0 && set.names_len() == 0);
            let held = set.segs.capacity() + 12 * (set.nodes.capacity() + set.fields.capacity());
            assert!(held < 64 * 1024, "{held}");
        }
    }
}
