//! Rules on the country and network of the client (`geo`). The data plane looks both up; an
//! address without an entry has the country `ZZ` and the network 0, so that a rule can name it.

use fastwaf_core::{
    CompileError, CompiledGuard, Feature, GuardDecision, HeadFacts, PlaceConditions, PluginContext,
    Reason, RequestGuard,
};
use fastwaf_ir::plugins::{GeoIr, ReputationActionIr, ids};

use crate::guard::{Acting, invalid_rule, order, react};

/// The `geo` plugin.
pub struct Geo;

struct Rule {
    id: String,
    of: PlaceConditions,
    action: ReputationActionIr,
}

struct Compiled(Vec<Rule>);

fn invalid(m: impl std::fmt::Display) -> CompileError {
    invalid_rule(ids::GEO, m)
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
            let of = PlaceConditions::new(&r.countries, &r.not_countries, r.asns, r.not_asns)
                .map_err(|m| invalid(format!("rule {}: {m}", r.name)))?;
            rules.push(Rule {
                id: format!("geo.{}", r.name),
                of,
                action: r.action,
            });
        }
        order(ids::GEO, &mut rules)?;
        Ok(Box::new(Compiled(rules)))
    }
}

impl Acting for Rule {
    fn id(&self) -> &str {
        &self.id
    }

    fn action(&self) -> &ReputationActionIr {
        &self.action
    }
}

impl CompiledGuard for Compiled {
    fn check(&self, head: &HeadFacts<'_>) -> GuardDecision {
        let place = head.tx.client_geo;
        let matching = self.0.iter().filter(|r| r.of.matches(place));
        react(matching, "geo", Reason::Geo, "geo.block")
    }
}
