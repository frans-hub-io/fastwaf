//! Rules on the TLS fingerprint of the client (`tls-fingerprint`). The gateway computes it from
//! the ClientHello; a client without one matches `none`, so that a rule can name it.

use fastwaf_core::{
    CompileError, CompiledGuard, Feature, GuardDecision, HeadFacts, Ja4, PluginContext, Reason,
    RequestGuard,
};
use fastwaf_ir::plugins::{ReputationActionIr, TlsFingerprintIr, ids};

use crate::guard::{Acting, invalid_rule, order, react};

/// The `tls-fingerprint` plugin.
pub struct TlsFingerprint;

/// Entries of a list: whole fingerprints, beginnings of some, and clients without any.
#[derive(Default)]
struct List {
    exact: Vec<Ja4>,
    prefixes: Vec<String>,
    none: bool,
}

struct Rule {
    id: String,
    any: Option<List>,
    not: List,
    action: ReputationActionIr,
}

struct Compiled(Vec<Rule>);

impl List {
    fn new(entries: &[String]) -> Result<Self, String> {
        let mut out = List::default();
        for e in entries {
            match e.strip_suffix('*') {
                _ if e == "none" => out.none = true,
                Some(p)
                    if (1..36).contains(&p.len())
                        && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
                {
                    out.prefixes.push(p.to_owned());
                }
                Some(_) => return Err(format!("{e:?} is not the beginning of a fingerprint")),
                None => out.exact.push(e.parse()?),
            }
        }
        out.exact.sort_unstable();
        Ok(out)
    }

    fn has(&self, client: Option<&Ja4>) -> bool {
        client.map_or(self.none, |j| {
            self.exact.binary_search(j).is_ok()
                || self.prefixes.iter().any(|p| j.as_str().starts_with(p))
        })
    }
}

impl RequestGuard for TlsFingerprint {
    fn id(&self) -> &'static str {
        ids::TLS_FINGERPRINT
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledGuard>, CompileError> {
        let bad = |m: String| invalid_rule(ids::TLS_FINGERPRINT, m);
        let ir: TlsFingerprintIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| bad(e.to_string()))?;
        let mut rules = Vec::with_capacity(ir.rules.len());
        for r in ir.rules {
            let id = format!("{}.{}", ids::TLS_FINGERPRINT, r.name);
            if r.ja4.is_empty() && r.not_ja4.is_empty() {
                return Err(bad(format!("{id} has no condition")));
            }
            let list = |l: &[String]| List::new(l).map_err(|m| bad(format!("{id}: {m}")));
            rules.push(Rule {
                any: (!r.ja4.is_empty()).then(|| list(&r.ja4)).transpose()?,
                not: list(&r.not_ja4)?,
                action: r.action,
                id,
            });
        }
        order(ids::TLS_FINGERPRINT, &mut rules)?;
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
        let client = head.tx.client_ja4.as_ref();
        let matching = self
            .0
            .iter()
            .filter(|r| r.any.as_ref().is_none_or(|l| l.has(client)) && !r.not.has(client));
        react(
            matching,
            ids::TLS_FINGERPRINT,
            Reason::TlsFingerprint,
            "tls-fingerprint.block",
        )
    }
}
