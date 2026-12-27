//! Rules on the country and network of the client (`geo`). The data plane looks both up; an
//! address without an entry has the country `ZZ` and the network 0, so that a rule can name it.

use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompileError, CompiledGuard, Country, Diagnostic, Feature, GuardDecision, GuardHit, HeadFacts,
    PluginContext, Reason, RequestGuard,
};
use fastwaf_ir::plugins::{GeoIr, ReputationActionIr, ids};

use crate::guard::valid_tag;

/// The `geo` plugin.
pub struct Geo;

struct Rule {
    id: String,
    countries: Vec<Country>,
    not_countries: Vec<Country>,
    asns: Vec<u32>,
    not_asns: Vec<u32>,
    action: ReputationActionIr,
}

/// Blocking rules first.
struct Compiled(Vec<Rule>);

fn invalid(m: impl std::fmt::Display) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::error(
        codes::POLICY_INVALID,
        format!("geo: {m}"),
    ))
}

fn countries(list: &[String]) -> Result<Vec<Country>, String> {
    let mut out = list
        .iter()
        .map(|c| c.parse())
        .collect::<Result<Vec<Country>, _>>()?;
    out.sort_unstable();
    Ok(out)
}

fn sorted(mut list: Vec<u32>) -> Vec<u32> {
    list.sort_unstable();
    list
}

impl RequestGuard for Geo {
    fn id(&self) -> &'static str {
        ids::GEO
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        let ir: GeoIr = serde_json::from_value(cx.config().clone()).map_err(invalid)?;
        let mut rules = Vec::with_capacity(ir.rules.len());
        for r in ir.rules {
            let bad = |m: String| invalid(format!("rule {}: {m}", r.name));
            if matches!(&r.action, ReputationActionIr::Tag(t) if !valid_tag(t)) {
                return Err(bad("not a valid tag".into()));
            }
            let rule = Rule {
                id: format!("geo.{}", r.name),
                countries: countries(&r.countries).map_err(bad)?,
                not_countries: countries(&r.not_countries).map_err(bad)?,
                asns: sorted(r.asns),
                not_asns: sorted(r.not_asns),
                action: r.action,
            };
            if rule.countries.is_empty()
                && rule.not_countries.is_empty()
                && rule.asns.is_empty()
                && rule.not_asns.is_empty()
            {
                return Err(invalid(format!("{} has no condition", rule.id)));
            }
            rules.push(rule);
        }
        rules.sort_by_key(|r| r.action != ReputationActionIr::Block);
        Ok(Box::new(Compiled(rules)))
    }
}

impl Rule {
    fn matches(&self, country: Country, asn: u32) -> bool {
        fn one_of<T: Ord>(list: &[T], v: &T) -> bool {
            list.is_empty() || list.binary_search(v).is_ok()
        }
        one_of(&self.countries, &country)
            && one_of(&self.asns, &asn)
            && self.not_countries.binary_search(&country).is_err()
            && self.not_asns.binary_search(&asn).is_err()
    }
}

impl CompiledGuard for Compiled {
    fn check(&self, head: &HeadFacts<'_>) -> GuardDecision {
        let geo = head.tx.client_geo;
        let (country, asn) = (
            geo.country.unwrap_or(Country::UNKNOWN),
            geo.asn.unwrap_or(0),
        );
        let mut hits = Vec::new();
        for r in self.0.iter().filter(|r| r.matches(country, asn)) {
            let mut hit = GuardHit {
                rule: r.id.clone(),
                family: "geo",
                score: 0,
                tag: None,
            };
            match &r.action {
                ReputationActionIr::Block => {
                    return GuardDecision::Deny {
                        hit,
                        reason: Reason::Geo,
                        code: "geo.block",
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
