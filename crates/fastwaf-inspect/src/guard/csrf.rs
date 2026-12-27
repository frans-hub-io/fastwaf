//! Requests that another site makes a browser send (`csrf`).
//!
//! Browsers say where a request comes from in `Sec-Fetch-Site`, and older ones in `Origin`; a
//! page cannot change either. A request with neither does not come from a browser, so there is
//! no victim whose cookies it could use. No token has to be put into forms.

use fastwaf_core::path_pattern::PathPattern;
use fastwaf_core::{
    CompileError, CompiledGuard, Feature, GuardDecision, GuardHit, HeadFacts, PluginContext,
    Reason, RequestGuard,
};
use fastwaf_ir::plugins::{CsrfIr, ids};

use crate::guard::{invalid_rule, patterns};

/// The `csrf` plugin.
pub struct Csrf;

struct Compiled {
    ir: CsrfIr,
    exempt: Vec<PathPattern>,
}

impl RequestGuard for Csrf {
    fn id(&self) -> &'static str {
        ids::CSRF
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        let bad = |m: String| invalid_rule(ids::CSRF, m);
        let ir: CsrfIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| bad(e.to_string()))?;
        let exempt = patterns(&ir.exempt_paths).map_err(bad)?;
        Ok(Box::new(Compiled { ir, exempt }))
    }
}

/// `scheme://host[:port]` in parts, without the default port.
fn split(origin: &str) -> Option<(&str, &str)> {
    let (scheme, host) = origin.split_once("://")?;
    let port = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => "",
    };
    Some((scheme, host.strip_suffix(port).unwrap_or(host)))
}

impl Compiled {
    fn trusts(&self, origin: &str) -> bool {
        let Some((scheme, host)) = split(origin) else {
            return false;
        };
        self.ir.trusted_origins.iter().any(|t| {
            split(t).is_some_and(|(s, h)| {
                s == scheme
                    && match h.strip_prefix("*.") {
                        Some(parent) => host
                            .strip_suffix(parent)
                            .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.')),
                        None => h == host,
                    }
            })
        })
    }

    fn is_foreign(&self, head: &HeadFacts<'_>) -> bool {
        let tx = &head.tx;
        if matches!(tx.method, b"GET" | b"HEAD" | b"OPTIONS") {
            return false;
        }
        let origin = tx.headers.first(b"origin").map(<[u8]>::to_ascii_lowercase);
        let origin = origin
            .as_deref()
            .map(|o| std::str::from_utf8(o).unwrap_or("null"));
        let own = match tx.headers.first(b"sec-fetch-site") {
            Some(site) => site == b"same-origin" || site == b"none",
            None => origin.is_none_or(|o| {
                let host = tx.authority.to_ascii_lowercase();
                split(o).is_some_and(|(scheme, h)| {
                    let ours = std::str::from_utf8(&host).unwrap_or_default();
                    split(&format!("{scheme}://{ours}")).is_some_and(|(_, ours)| ours == h)
                })
            }),
        };
        !own && !origin.is_some_and(|o| self.trusts(o))
            && !(tx.path_resolved && self.exempt.iter().any(|p| p.covers(tx.path)))
    }
}

impl CompiledGuard for Compiled {
    fn check(&self, head: &HeadFacts<'_>) -> GuardDecision {
        if !self.is_foreign(head) {
            return GuardDecision::Pass;
        }
        let hit = GuardHit {
            rule: "csrf.cross-site".into(),
            family: ids::CSRF,
            score: 0,
            tag: None,
        };
        if !self.ir.block {
            return GuardDecision::Note(vec![hit]);
        }
        GuardDecision::Deny {
            hit,
            reason: Reason::Csrf,
            code: "csrf.crossSite",
            retry_after: None,
        }
    }
}
