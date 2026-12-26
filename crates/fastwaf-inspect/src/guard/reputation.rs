//! IP reputation (`ip-reputation`): an action per category of an address set.
//!
//! The set is an extension object of its own (`ip-reputation-set`), so that a feed update does
//! not touch policies, and policies that name the same set share one copy of it. [`pack`] builds
//! the object from address lists.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompileError, CompiledGuard, Diagnostic, Feature, GuardDecision, GuardHit, HeadFacts,
    PluginContext, Reason, RequestGuard,
};
use fastwaf_ir::plugins::{IpRangesIr, IpReputationIr, IpSetIr, ReputationActionIr, ids};
use ipnet::IpNet;

use crate::guard::Shared;

/// The `ip-reputation` plugin.
pub struct IpReputation;

struct Ranges {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

type Set = BTreeMap<String, Ranges>;

static SETS: Shared<Set> = Shared::new();

struct Compiled {
    /// Categories with an action, blocking ones first.
    actions: Vec<(String, ReputationActionIr)>,
    set: Arc<Set>,
}

fn invalid(m: impl std::fmt::Display) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::error(
        codes::POLICY_INVALID,
        format!("IP reputation: {m}"),
    ))
}

/// Reads packed pairs and checks their order, which the search relies on.
fn unpack<const N: usize, T: Copy + Ord>(
    text: &str,
    read: fn([u8; N]) -> T,
) -> Result<Vec<(T, T)>, &'static str> {
    let bytes = STANDARD.decode(text).map_err(|_| "not base64")?;
    let (values, rest) = bytes.as_chunks::<N>();
    if !rest.is_empty() || !values.len().is_multiple_of(2) {
        return Err("not whole ranges");
    }
    let out: Vec<(T, T)> = values
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| (read(p[0]), read(p[1])))
        .collect();
    let ordered = out.iter().all(|(a, b)| a <= b) && out.windows(2).all(|w| w[0].1 < w[1].0);
    if ordered {
        Ok(out)
    } else {
        Err("ranges are not in order")
    }
}

fn within<T: Copy + Ord>(ranges: &[(T, T)], ip: T) -> bool {
    let i = ranges.partition_point(|(first, _)| *first <= ip);
    i > 0 && ip <= ranges[i - 1].1
}

impl Ranges {
    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => within(&self.v4, ip.to_bits()),
            IpAddr::V6(ip) => within(&self.v6, ip.to_bits()),
        }
    }
}

impl RequestGuard for IpReputation {
    fn id(&self) -> &'static str {
        ids::IP_REPUTATION
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn data_ids(&self) -> &'static [&'static str] {
        &[ids::IP_REPUTATION_SET]
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        let ir: IpReputationIr = serde_json::from_value(cx.config().clone()).map_err(invalid)?;
        let object = cx
            .object(ids::IP_REPUTATION_SET)
            .ok_or_else(|| invalid("the policy has no address set"))?;
        for (category, action) in &ir.categories {
            if let ReputationActionIr::Tag(t) = action
                && (t.is_empty()
                    || t.len() > 64
                    || !t
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b)))
            {
                return Err(invalid(format!("category {category}: not a valid tag")));
            }
        }
        let set = SETS.get(object.digest, || {
            let ir: IpSetIr = serde_json::from_value(object.config.clone()).map_err(invalid)?;
            ir.categories
                .into_iter()
                .map(|(name, r)| {
                    let bad = |m: &str| invalid(format!("category {name}: {m}"));
                    let ranges = Ranges {
                        v4: unpack(&r.v4, u32::from_be_bytes).map_err(bad)?,
                        v6: unpack(&r.v6, u128::from_be_bytes).map_err(bad)?,
                    };
                    Ok((name, ranges))
                })
                .collect::<Result<Set, CompileError>>()
        })?;
        let mut actions: Vec<_> = ir.categories.into_iter().collect();
        actions.sort_by_key(|(_, a)| *a != ReputationActionIr::Block);
        Ok(Box::new(Compiled { actions, set }))
    }
}

impl CompiledGuard for Compiled {
    fn check(&self, head: &HeadFacts<'_>) -> GuardDecision {
        let Some(ip) = head.tx.client_ip.map(|ip| ip.to_canonical()) else {
            return GuardDecision::Pass;
        };
        let mut hits = Vec::new();
        for (category, action) in &self.actions {
            if !self.set.get(category).is_some_and(|r| r.contains(ip)) {
                continue;
            }
            let mut hit = GuardHit {
                rule: format!("ip-reputation.{category}"),
                family: "ip-reputation",
                score: 0,
                tag: None,
            };
            match action {
                ReputationActionIr::Block => {
                    return GuardDecision::Deny {
                        hit,
                        reason: Reason::IpReputation,
                        code: "ipReputation.block",
                        retry_after: None,
                    };
                }
                ReputationActionIr::Log => {}
                ReputationActionIr::Tag(t) => hit.tag = Some(t.clone()),
                ReputationActionIr::Score(n) => hit.score = *n,
            }
            hits.push(hit);
        }
        if hits.is_empty() {
            GuardDecision::Pass
        } else {
            GuardDecision::Note(hits)
        }
    }
}

fn merge<T: Copy + Ord>(mut all: Vec<(T, T)>, next: fn(T) -> Option<T>) -> Vec<(T, T)> {
    all.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(all.len());
    for (first, last) in all {
        match out.last_mut() {
            Some(prev) if next(prev.1).is_none_or(|n| first <= n) => prev.1 = prev.1.max(last),
            _ => out.push((first, last)),
        }
    }
    out
}

/// Builds the address set object from lists: one address or network per line, `#` and `;` start
/// a comment. Overlapping and adjacent ranges are merged. The error names category and line.
pub fn pack<'a>(lists: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<IpSetIr, String> {
    let mut set = IpSetIr::default();
    for (category, text) in lists {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for (i, line) in text.lines().enumerate() {
            let entry = line.split(['#', ';']).next().unwrap_or("").trim();
            if entry.is_empty() {
                continue;
            }
            let net: IpNet = entry
                .parse()
                .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| format!("{category}, line {}: not an address or network", i + 1))?;
            match net {
                IpNet::V4(n) => v4.push((n.network().to_bits(), n.broadcast().to_bits())),
                IpNet::V6(n) => v6.push((n.network().to_bits(), n.broadcast().to_bits())),
            }
        }
        let v4: Vec<u8> = merge(v4, |v: u32| v.checked_add(1))
            .into_iter()
            .flat_map(|(a, b)| [a.to_be_bytes(), b.to_be_bytes()].concat())
            .collect();
        let v6: Vec<u8> = merge(v6, |v: u128| v.checked_add(1))
            .into_iter()
            .flat_map(|(a, b)| [a.to_be_bytes(), b.to_be_bytes()].concat())
            .collect();
        set.categories.insert(
            category.to_owned(),
            IpRangesIr {
                v4: STANDARD.encode(v4),
                v6: STANDARD.encode(v6),
            },
        );
    }
    Ok(set)
}
