//! Which addresses a listener serves: its CIDR lists, then its rules on the country and the
//! network of the client.

use std::net::IpAddr;

use fastwaf_core::ClientGeo;
use fastwaf_gw_model::ir::ListenerLimitsIr;

use crate::Ctx;
use crate::audit::AuditEvent;
use crate::conn::{Refusal, cidr_allowed};

/// Why a listener does not serve an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Its CIDR lists.
    Address,
    /// A source rule.
    Rule(String, ClientGeo),
}

/// Why `limits` refuse `ip`; `place` is asked only when there are rules.
pub(crate) fn refusal(
    limits: &ListenerLimitsIr,
    ip: IpAddr,
    place: impl FnOnce() -> ClientGeo,
) -> Option<Refused> {
    if !cidr_allowed(limits, ip) {
        return Some(Refused::Address);
    }
    if !limits.source_rules.iter().any(|r| r.block) {
        return None;
    }
    let place = place();
    limits
        .source_rules
        .iter()
        .find(|r| r.block && r.of.matches(place))
        .map(|r| Refused::Rule(r.name.clone(), place))
}

impl Ctx {
    /// Why a listener with `limits` refuses `ip`.
    pub(crate) fn refusal(&self, limits: &ListenerLimitsIr, ip: IpAddr) -> Option<Refused> {
        refusal(limits, ip, || self.http.client_geo(ip))
    }

    /// Counts and logs a source that a listener refused.
    pub(crate) fn refuse_source(&self, transport: &str, name: &str, ip: IpAddr, why: Refused) {
        let label = Refusal::Denied.label();
        self.metrics.connection(name, label);
        self.audit
            .connection(transport, name, ip, None, Some(label));
        let (rule, place) = match why {
            Refused::Address => (None, ClientGeo::default()),
            Refused::Rule(rule, place) => (Some(rule), place),
        };
        self.audit.emit(AuditEvent {
            kind: "l4_refused",
            listener: name.to_owned(),
            source: Some(ip),
            reason: Some(label.to_owned()),
            rule,
            country: place.country,
            asn: place.asn,
            ..AuditEvent::default()
        });
    }

    /// Logs the rules that match a source without refusing it.
    pub(crate) fn log_source(&self, limits: &ListenerLimitsIr, name: &str, ip: IpAddr) {
        if limits.source_rules.iter().all(|r| r.block) {
            return;
        }
        let place = self.http.client_geo(ip);
        let matching = limits.source_rules.iter();
        for r in matching.filter(|r| !r.block && r.of.matches(place)) {
            self.audit.emit(AuditEvent {
                kind: "l4_source_rule",
                listener: name.to_owned(),
                source: Some(ip),
                rule: Some(r.name.clone()),
                country: place.country,
                asn: place.asn,
                enforced: Some(false),
                ..AuditEvent::default()
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use fastwaf_core::PlaceConditions;
    use fastwaf_gw_model::ir::SourceRuleIr;

    use super::*;

    #[test]
    fn address_lists_come_first_and_only_block_rules_refuse() {
        let rule = |name: &str, not: &str, block| SourceRuleIr {
            name: name.into(),
            of: PlaceConditions::new(&[], &[not.to_owned()], vec![], vec![]).unwrap(),
            block,
        };
        let mut l = ListenerLimitsIr {
            deny_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            ..ListenerLimitsIr::default()
        };
        let at = |c: &str| ClientGeo {
            country: c.parse().ok(),
            asn: None,
        };
        let ip = "198.51.100.7".parse().unwrap();
        let unasked = || -> ClientGeo { panic!("no rule needs the place") };
        assert_eq!(refusal(&l, ip, unasked), None);
        let denied = "203.0.113.7".parse().unwrap();
        l.source_rules = vec![rule("watch", "PL", false)];
        assert_eq!(refusal(&l, ip, unasked), None);
        l.source_rules.push(rule("home", "UA", true));
        assert_eq!(refusal(&l, denied, unasked), Some(Refused::Address));
        assert_eq!(refusal(&l, ip, || at("UA")), None);
        assert_eq!(
            refusal(&l, ip, || at("PL")),
            Some(Refused::Rule("home".into(), at("PL")))
        );
        assert!(refusal(&l, ip, ClientGeo::default).is_some());
    }
}
