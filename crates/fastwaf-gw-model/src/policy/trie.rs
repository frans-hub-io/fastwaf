//! Rule topic filters in a trie by level, and the three matches the policy needs:
//!
//! - **name**: a Topic Name (PUBLISH, DELIVER, WILL) against the rule filters (MQTT 3.1.1 and
//!   MQTT 5 §4.7);
//! - **subset**: a subscribed filter `S` is covered by an allow rule filter `A` when every topic
//!   `S` matches, `A` matches too;
//! - **overlap**: a subscribed filter `S` meets a deny rule filter `D` when some topic matches
//!   both.
//!
//! All three follow [MQTT-4.7.2-1]: a filter that starts with a wildcard does not match a topic
//! that starts with `$`. `%c`, `%u` and `%cn` stand for a whole level (the client id, the
//! username and the certificate identity). When the value cannot be a level (absent, empty, or
//! with `/`, `+` or `#`), an allow rule does not match there and a deny rule matches as if the
//! level were `+` (fail closed).

use std::collections::HashMap;

/// Most levels in a rule filter.
pub(crate) const MAX_RULE_LEVELS: usize = 64;

/// One level of a rule filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level<'a> {
    Literal(&'a str),
    Plus,
    Hash,
    ClientId,
    Username,
    CertId,
}

/// Parses a rule filter; the error is a message for a diagnostic.
pub(crate) fn parse(filter: &str) -> Result<Vec<Level<'_>>, String> {
    if filter.is_empty() {
        return Err("empty topic filter".into());
    }
    if ["$share/", "$queue/", "$delayed/", "$exclusive/"]
        .iter()
        .any(|p| filter.starts_with(p))
    {
        return Err(
            "rule filters are matched against the topic a message stands for, without a \
             $share/{name}/, $queue/, $delayed/{seconds}/ or $exclusive/ prefix; write the \
             filter without it"
                .into(),
        );
    }
    let parts: Vec<&str> = filter.split('/').collect();
    if parts.len() > MAX_RULE_LEVELS {
        return Err(format!("more than {MAX_RULE_LEVELS} levels"));
    }
    let last = parts.len() - 1;
    parts
        .iter()
        .enumerate()
        .map(|(i, p)| match *p {
            "#" if i == last => Ok(Level::Hash),
            "#" => Err("'#' must be the last level".to_owned()),
            "+" => Ok(Level::Plus),
            "%c" => Ok(Level::ClientId),
            "%u" => Ok(Level::Username),
            "%cn" => Ok(Level::CertId),
            p if p.contains(['#', '+']) => Err("a wildcard must be a whole level".to_owned()),
            p if p.contains("%c") || p.contains("%u") => {
                Err("%c, %u and %cn must be a whole level".to_owned())
            }
            p => Ok(Level::Literal(p)),
        })
        .collect()
}

#[derive(Debug, Default)]
struct Node {
    literal: HashMap<Box<str>, u32>,
    plus: Option<u32>,
    hash: Option<u32>,
    client: Option<u32>,
    user: Option<u32>,
    cert: Option<u32>,
    rules: Vec<u32>,
    /// Lowest deny rule at this node or below (`NONE` without one).
    min_deny: u32,
    /// Lowest deny rule at this node or below that applies to every client.
    min_open_deny: u32,
    /// The children with a deny rule at or below them, by ascending `min_deny`, each with
    /// whether it is a literal level that starts with `$`.
    deny_children: Vec<(u32, bool)>,
}

/// No rule.
const NONE: u32 = u32::MAX;

/// A trie of rule filters; each node lists the rules whose filter ends there.
#[derive(Debug)]
pub(crate) struct Trie {
    nodes: Vec<Node>,
    /// `min_deny` and `min_open_deny` of the root without its literal children that start
    /// with `$` (what a subscribed `#` can meet, [MQTT-4.7.2-1]).
    root_wild: (u32, u32),
}

impl Default for Trie {
    fn default() -> Self {
        Trie {
            nodes: vec![Node::default()],
            root_wild: (NONE, NONE),
        }
    }
}

/// A `%c` or `%u` value as a level.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Var<'a> {
    Level(&'a str),
    Invalid,
}

impl<'a> Var<'a> {
    pub(crate) fn of(v: Option<&'a str>) -> Self {
        match v {
            Some(s) if !s.is_empty() && !s.contains(['/', '+', '#']) => Var::Level(s),
            _ => Var::Invalid,
        }
    }
}

/// What the walks are matching with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ids<'a> {
    pub(crate) client: Var<'a>,
    pub(crate) user: Var<'a>,
    pub(crate) cert: Var<'a>,
}

/// Receives the rules a walk reaches. `deny_only` is set below a `%c`, `%u` or `%cn` level
/// whose value was invalid.
pub(crate) trait Visit {
    fn rules(&mut self, rules: &[u32], deny_only: bool);
    /// The lowest deny rule found so far (`u32::MAX` for none); a subtree whose lowest deny
    /// rule is not below it cannot change the decision.
    fn deny_bound(&self) -> u32;
    /// Records deny rule `rule`, which applies to every client.
    fn deny_open(&mut self, rule: u32);
}

fn split(s: &str) -> (&str, Option<&str>) {
    match s.split_once('/') {
        Some((l, r)) => (l, Some(r)),
        None => (s, None),
    }
}

impl Trie {
    pub(crate) fn insert(&mut self, levels: &[Level<'_>], rule: u32) {
        let mut at = 0usize;
        for level in levels {
            let next = self.nodes.len() as u32;
            let node = &mut self.nodes[at];
            let slot = match level {
                Level::Literal(l) => node.literal.entry((*l).into()).or_insert(u32::MAX),
                Level::Plus => node.plus.get_or_insert(u32::MAX),
                Level::Hash => node.hash.get_or_insert(u32::MAX),
                Level::ClientId => node.client.get_or_insert(u32::MAX),
                Level::Username => node.user.get_or_insert(u32::MAX),
                Level::CertId => node.cert.get_or_insert(u32::MAX),
            };
            let created = *slot == u32::MAX;
            if created {
                *slot = next;
            }
            at = *slot as usize;
            if created {
                self.nodes.push(Node::default());
            }
        }
        self.nodes[at].rules.push(rule);
    }

    /// Computes the per-node lowest deny rules; `deny(rule)` is `Some(applies_to_every_client)`
    /// for deny rules and `None` for allow rules. Call once after the last insert.
    pub(crate) fn finish(&mut self, deny: &dyn Fn(u32) -> Option<bool>) {
        self.fill(0, deny);
        let root = &self.nodes[0];
        let mut wild = (NONE, NONE);
        let children = root
            .literal
            .iter()
            .filter(|(l, _)| !l.starts_with('$'))
            .map(|(_, c)| *c)
            .chain(
                [root.plus, root.hash, root.client, root.user, root.cert]
                    .into_iter()
                    .flatten(),
            );
        for c in children {
            let n = &self.nodes[c as usize];
            wild = (wild.0.min(n.min_deny), wild.1.min(n.min_open_deny));
        }
        self.root_wild = wild;
    }

    fn fill(&mut self, at: usize, deny: &dyn Fn(u32) -> Option<bool>) -> (u32, u32) {
        let n = &self.nodes[at];
        let children: Vec<(u32, bool)> = n
            .literal
            .iter()
            .map(|(l, c)| (*c, l.starts_with('$')))
            .chain(
                [n.plus, n.hash, n.client, n.user, n.cert]
                    .into_iter()
                    .flatten()
                    .map(|c| (c, false)),
            )
            .collect();
        let mut best = (NONE, NONE);
        for &r in &n.rules {
            if let Some(open) = deny(r) {
                best.0 = best.0.min(r);
                if open {
                    best.1 = best.1.min(r);
                }
            }
        }
        let mut deny_children = Vec::new();
        for (c, dollar) in children {
            let (a, o) = self.fill(c as usize, deny);
            best = (best.0.min(a), best.1.min(o));
            if a != NONE {
                deny_children.push((a, c, dollar));
            }
        }
        deny_children.sort_unstable();
        let n = &mut self.nodes[at];
        n.min_deny = best.0;
        n.min_open_deny = best.1;
        n.deny_children = deny_children.into_iter().map(|(_, c, d)| (c, d)).collect();
        best
    }

    /// Matches a Topic Name.
    pub(crate) fn name(&self, topic: &str, ids: Ids<'_>, v: &mut dyn Visit) {
        self.walk_name(0, Some(topic), 0, topic.starts_with('$'), false, ids, v);
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_name(
        &self,
        at: usize,
        rest: Option<&str>,
        depth: usize,
        dollar: bool,
        deny_only: bool,
        ids: Ids<'_>,
        v: &mut dyn Visit,
    ) {
        let n = &self.nodes[at];
        let wild_ok = !(depth == 0 && dollar);
        if let Some(h) = n.hash
            && wild_ok
        {
            v.rules(&self.nodes[h as usize].rules, deny_only);
        }
        let Some(s) = rest else {
            v.rules(&n.rules, deny_only);
            return;
        };
        let (level, rest) = split(s);
        let d = depth + 1;
        if let Some(&c) = n.literal.get(level) {
            self.walk_name(c as usize, rest, d, dollar, deny_only, ids, v);
        }
        if let Some(c) = n.plus
            && wild_ok
        {
            self.walk_name(c as usize, rest, d, dollar, deny_only, ids, v);
        }
        for (child, var) in [
            (n.client, ids.client),
            (n.user, ids.user),
            (n.cert, ids.cert),
        ] {
            match (child, var) {
                (Some(c), Var::Level(x)) if x == level => {
                    self.walk_name(c as usize, rest, d, dollar, deny_only, ids, v);
                }
                (Some(c), Var::Invalid) => {
                    self.walk_name(c as usize, rest, d, dollar, true, ids, v)
                }
                _ => {}
            }
        }
    }

    /// Allow rules whose filter covers the subscribed filter `s`.
    pub(crate) fn subset(&self, s: &str, ids: Ids<'_>, v: &mut dyn Visit) {
        let dollar = split(s).0.starts_with('$');
        self.walk_subset(0, Some(s), 0, dollar, ids, v);
    }

    fn walk_subset(
        &self,
        at: usize,
        rest: Option<&str>,
        depth: usize,
        dollar: bool,
        ids: Ids<'_>,
        v: &mut dyn Visit,
    ) {
        let n = &self.nodes[at];
        if let Some(h) = n.hash
            && !(depth == 0 && dollar)
        {
            v.rules(&self.nodes[h as usize].rules, false);
        }
        let Some(s) = rest else {
            v.rules(&n.rules, false);
            return;
        };
        let (level, rest) = split(s);
        let d = depth + 1;
        match level {
            // A subscribed `x/#` also matches `x`, which only an `x/#` rule covers. At the
            // root there is no empty topic, so `+/#` covers `#` as well.
            "#" => {
                if depth == 0
                    && let Some(p) = n.plus
                    && let Some(h) = self.nodes[p as usize].hash
                {
                    v.rules(&self.nodes[h as usize].rules, false);
                }
            }
            "+" => {
                if let Some(c) = n.plus {
                    self.walk_subset(c as usize, rest, d, dollar, ids, v);
                }
            }
            lit => {
                if let Some(&c) = n.literal.get(lit) {
                    self.walk_subset(c as usize, rest, d, dollar, ids, v);
                }
                if let Some(c) = n.plus
                    && !(depth == 0 && dollar)
                {
                    self.walk_subset(c as usize, rest, d, dollar, ids, v);
                }
                for (child, var) in [
                    (n.client, ids.client),
                    (n.user, ids.user),
                    (n.cert, ids.cert),
                ] {
                    if let (Some(c), Var::Level(x)) = (child, var)
                        && x == lit
                    {
                        self.walk_subset(c as usize, rest, d, dollar, ids, v);
                    }
                }
            }
        }
    }

    /// Deny rules whose filter overlaps the subscribed filter `s`.
    pub(crate) fn overlap(&self, s: &str, ids: Ids<'_>, v: &mut dyn Visit) {
        let dollar = split(s).0.starts_with('$');
        self.walk_overlap(0, Some(s), 0, dollar, ids, v);
    }

    fn walk_overlap(
        &self,
        at: usize,
        rest: Option<&str>,
        depth: usize,
        dollar: bool,
        ids: Ids<'_>,
        v: &mut dyn Visit,
    ) {
        let n = &self.nodes[at];
        if n.min_deny >= v.deny_bound() {
            return;
        }
        let wild_ok = !(depth == 0 && dollar);
        if let Some(h) = n.hash
            && wild_ok
        {
            v.rules(&self.nodes[h as usize].rules, false);
        }
        let Some(s) = rest else {
            v.rules(&n.rules, false);
            return;
        };
        let (level, rest) = split(s);
        let d = depth + 1;
        match level {
            "#" => {
                v.rules(&n.rules, false);
                let (any, open) = if depth == 0 {
                    self.root_wild
                } else {
                    (n.min_deny, n.min_open_deny)
                };
                if any >= v.deny_bound() {
                    return;
                }
                if any == open {
                    v.deny_open(any);
                    return;
                }
                self.subtree(at, depth, v);
            }
            "+" => {
                for &(c, dollar_literal) in &n.deny_children {
                    if self.nodes[c as usize].min_deny >= v.deny_bound() {
                        break;
                    }
                    if Some(c) != n.hash && !(depth == 0 && dollar_literal) {
                        self.walk_overlap(c as usize, rest, d, dollar, ids, v);
                    }
                }
            }
            lit => {
                if let Some(&c) = n.literal.get(lit) {
                    self.walk_overlap(c as usize, rest, d, dollar, ids, v);
                }
                if let Some(c) = n.plus
                    && wild_ok
                {
                    self.walk_overlap(c as usize, rest, d, dollar, ids, v);
                }
                for (child, var) in [
                    (n.client, ids.client),
                    (n.user, ids.user),
                    (n.cert, ids.cert),
                ] {
                    let reaches = match var {
                        Var::Level(x) => x == lit,
                        Var::Invalid => true,
                    };
                    if let Some(c) = child
                        && reaches
                    {
                        self.walk_overlap(c as usize, rest, d, dollar, ids, v);
                    }
                }
            }
        }
    }

    /// Every rule below `at` (a subscribed `#` meets all of them), except literal children of
    /// the root that start with `$` ([MQTT-4.7.2-1]).
    ///
    /// Only the deny rules matter here, so subtrees that cannot lower the deny bound are
    /// skipped, and a subtree whose lowest deny rule applies to every client is answered from
    /// the per-node minimum.
    fn subtree(&self, at: usize, depth: usize, v: &mut dyn Visit) {
        for &(c, dollar_literal) in &self.nodes[at].deny_children {
            let child = &self.nodes[c as usize];
            if child.min_deny >= v.deny_bound() {
                break;
            }
            if depth == 0 && dollar_literal {
                continue;
            }
            if child.min_deny == child.min_open_deny {
                v.deny_open(child.min_deny);
                continue;
            }
            v.rules(&child.rules, false);
            self.subtree(c as usize, depth + 1, v);
        }
    }
}
