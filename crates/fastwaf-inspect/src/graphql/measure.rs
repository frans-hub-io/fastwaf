//! Depth, cost and aliases of a document.

use std::collections::HashMap;

use apollo_parser::Parser;
use apollo_parser::cst::{
    self, Argument, CstNode, Definition, FragmentDefinition, Selection, SelectionSet, Value,
};
use fastwaf_core::{Decoded, Finding, FindingKind, Location, Reason};
use fastwaf_ir::plugins::CheckAction;

use crate::graphql::Config;
use crate::graphql::request::Operation;

/// Nesting the parser follows inside one definition.
const MAX_NESTING: usize = 200;
/// Nesting followed across fragments; more is refused whatever `maxDepth` says.
const MAX_LEVEL: u32 = 256;
/// Findings per document.
const MAX_FINDINGS: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Measure {
    pub(super) depth: u32,
    pub(super) cost: u64,
    pub(super) aliases: u64,
    pub(super) introspection: bool,
}

impl Measure {
    fn join(&mut self, other: Measure) {
        self.depth = self.depth.max(other.depth);
        self.cost = self.cost.saturating_add(other.cost);
        self.aliases = self.aliases.saturating_add(other.aliases);
        self.introspection |= other.introspection;
    }
}

struct Walk<'a> {
    config: &'a Config,
    op: &'a Operation,
    /// Default values of the variables of the operation being measured.
    defaults: HashMap<String, u64>,
    fragments: HashMap<String, FragmentDefinition>,
    /// Measured fragments by name and whether they sit under a sliced field; `None` while one is
    /// being measured.
    done: HashMap<(String, bool), Option<Measure>>,
    out: &'a mut Decoded,
    findings: usize,
    /// Selections that may still be visited: many operations over one large fragment would
    /// otherwise cost their product.
    steps: u64,
}

/// Measures a document; `None` when it was refused.
pub(super) fn measure(
    config: &Config,
    query: &str,
    op: &Operation,
    out: &mut Decoded,
) -> Option<Measure> {
    let tree = Parser::new(query)
        .recursion_limit(MAX_NESTING)
        .token_limit(usize::try_from(config.ir.max_tokens).unwrap_or(usize::MAX))
        .parse();
    if tree.errors().any(apollo_parser::Error::is_limit) {
        out.deny(Reason::LimitExceeded, "graphql.tokens");
        return None;
    }
    if tree.errors().next().is_some() {
        out.deny(Reason::ParseError, "graphql.syntax");
        return None;
    }
    let document = tree.document();
    for value in document
        .syntax()
        .descendants()
        .filter_map(cst::StringValue::cast)
    {
        let name = value
            .syntax()
            .ancestors()
            .find_map(Argument::cast)
            .and_then(|a| a.name())
            .map_or_else(String::new, |n| n.text().chars().take(64).collect());
        out.field(format!("/query/{name}"), String::from(value).into_bytes());
    }
    let mut operations = Vec::new();
    let mut fragments = HashMap::new();
    for d in document.definitions() {
        match d {
            Definition::OperationDefinition(o) => operations.push(o),
            Definition::FragmentDefinition(f) => {
                let Some(name) = f.fragment_name().and_then(|n| n.name()) else {
                    continue;
                };
                if fragments.insert(name.text().to_string(), f).is_some() {
                    out.deny(Reason::ParseError, "graphql.repeatedFragment");
                    return None;
                }
            }
            _ => {
                out.deny(Reason::ParseError, "graphql.notExecutable");
                return None;
            }
        }
    }
    let mut walk = Walk {
        config,
        op,
        defaults: HashMap::new(),
        fragments,
        done: HashMap::new(),
        out,
        findings: 0,
        steps: u64::from(config.ir.max_tokens).saturating_mul(4),
    };
    let mut most = Measure::default();
    for o in operations {
        walk.done.clear();
        walk.defaults = defaults(&o);
        let kind = o
            .operation_type()
            .map(|t| t.syntax().text().to_string())
            .unwrap_or_default();
        let root = config.schema.as_ref().map(|s| match kind.trim() {
            "mutation" => s.mutation.as_str(),
            "subscription" => s.subscription.as_str(),
            _ => s.query.as_str(),
        });
        let m = walk.selection(o.selection_set().as_ref(), root, false, 1)?;
        most.depth = most.depth.max(m.depth);
        most.cost = most.cost.max(m.cost);
        most.aliases = most.aliases.max(m.aliases);
        most.introspection |= m.introspection;
    }
    Some(most)
}

fn defaults(o: &cst::OperationDefinition) -> HashMap<String, u64> {
    o.variable_definitions()
        .into_iter()
        .flat_map(|v| v.variable_definitions())
        .filter_map(|v| {
            let name = v.variable()?.name()?.text().to_string();
            Some((name, int(&v.default_value()?.value()?)?))
        })
        .collect()
}

/// An integer literal; a negative one is 0, one that does not fit the largest.
fn int(v: &Value) -> Option<u64> {
    let Value::IntValue(i) = v else { return None };
    let text = i.int_token()?.text().to_string();
    if text.starts_with('-') {
        return Some(0);
    }
    Some(text.parse().unwrap_or(u64::MAX))
}

impl Walk<'_> {
    fn selection(
        &mut self,
        set: Option<&SelectionSet>,
        ty: Option<&str>,
        sliced: bool,
        level: u32,
    ) -> Option<Measure> {
        let mut total = Measure::default();
        let Some(set) = set else {
            return Some(total);
        };
        if level > MAX_LEVEL {
            self.out.deny(Reason::LimitExceeded, "graphql.depth");
            return None;
        }
        for s in set.selections() {
            self.steps = self.steps.saturating_sub(1);
            if self.steps == 0 {
                self.out.deny(Reason::LimitExceeded, "graphql.tokens");
                return None;
            }
            let m = match s {
                Selection::Field(f) => self.field(&f, ty, sliced, level)?,
                Selection::InlineFragment(f) => {
                    let on = f
                        .type_condition()
                        .and_then(|t| t.named_type()?.name())
                        .map(|n| n.text().to_string());
                    self.selection(
                        f.selection_set().as_ref(),
                        on.as_deref().or(ty),
                        sliced,
                        level + 1,
                    )?
                }
                Selection::FragmentSpread(f) => {
                    let Some(name) = f.fragment_name().and_then(|n| n.name()) else {
                        continue;
                    };
                    self.fragment(name.text().to_string(), sliced, level)?
                }
            };
            total.join(m);
        }
        Some(total)
    }

    fn fragment(&mut self, name: String, sliced: bool, level: u32) -> Option<Measure> {
        let Some(f) = self.fragments.get(&name).cloned() else {
            return Some(Measure::default());
        };
        let key = (name, sliced);
        match self.done.get(&key) {
            Some(Some(m)) => return Some(*m),
            Some(None) => {
                self.out.deny(Reason::ParseError, "graphql.fragmentCycle");
                return None;
            }
            None => {}
        }
        self.done.insert(key.clone(), None);
        let on = f
            .type_condition()
            .and_then(|t| t.named_type()?.name())
            .map(|n| n.text().to_string());
        let m = self.selection(f.selection_set().as_ref(), on.as_deref(), sliced, level + 1)?;
        self.done.insert(key, Some(m));
        Some(m)
    }

    /// One field: `cost + items × cost of its selection`.
    fn field(
        &mut self,
        f: &cst::Field,
        ty: Option<&str>,
        sliced: bool,
        level: u32,
    ) -> Option<Measure> {
        let name = f.name()?.text().to_string();
        let mut m = Measure {
            depth: 1,
            aliases: u64::from(f.alias().is_some()),
            introspection: name == "__schema" || name == "__type",
            ..Measure::default()
        };
        let config = self.config;
        let known = config
            .schema
            .as_ref()
            .zip(ty)
            .and_then(|(s, ty)| s.field(ty, &name).ok());
        if known == Some(None) && !name.starts_with("__") {
            self.unknown(ty.unwrap_or(""), &name);
            if self.out.denial.is_some() {
                return None;
            }
        }
        let known = known.flatten();
        let costs = &config.ir.field_costs;
        let own = ty
            .and_then(|ty| costs.get(&format!("{ty}.{name}")))
            .or_else(|| costs.get(&name))
            .copied()
            .unwrap_or(1);
        let list = known.is_some_and(|k| k.list);
        let slice = self.slice(f);
        let items = match slice {
            Some(n) => n.max(1),
            None if list && !sliced => u64::from(config.ir.default_list_size.max(1)),
            None => 1,
        };
        let child = self.selection(
            f.selection_set().as_ref(),
            known.map(|k| k.name.as_str()),
            slice.is_some() && !list,
            level + 1,
        )?;
        m.depth += child.depth;
        m.cost = u64::from(own).saturating_add(items.saturating_mul(child.cost));
        m.aliases = m.aliases.saturating_add(child.aliases);
        m.introspection |= child.introspection;
        Some(m)
    }

    /// The items a field asks for with `first`, `last` or `limit`.
    fn slice(&self, f: &cst::Field) -> Option<u64> {
        f.arguments()?
            .arguments()
            .filter(|a| {
                a.name()
                    .is_some_and(|n| matches!(&*n.text(), "first" | "last" | "limit"))
            })
            .filter_map(|a| match a.value()? {
                Value::Variable(v) => {
                    let name = v.name()?.text().to_string();
                    let given = self.op.variables.as_ref().and_then(|v| v.get(&name));
                    Some(match given {
                        Some(serde_json::Value::Number(n)) => {
                            n.as_u64().unwrap_or(if n.is_i64() { 0 } else { u64::MAX })
                        }
                        _ => self
                            .defaults
                            .get(&name)
                            .copied()
                            .unwrap_or_else(|| u64::from(self.config.ir.default_list_size)),
                    })
                }
                v => int(&v),
            })
            .max()
    }

    fn unknown(&mut self, ty: &str, name: &str) {
        self.findings += 1;
        if self.findings <= MAX_FINDINGS {
            let mut f = Finding::new(FindingKind::Detector, Location::Body, 0);
            f.rule = Some("graphql.unknownField".into());
            f.family = Some("graphql".into());
            f.field = Some(format!("{ty}.{name}").chars().take(128).collect());
            self.out.finding(f);
        }
        if self.config.ir.unknown_field == CheckAction::Block {
            self.out.deny(Reason::ContentPolicy, "graphql.unknownField");
        }
    }
}
