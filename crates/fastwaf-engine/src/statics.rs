//! Step 1: static rules (contract §4.1, §6.3, ADR-21).
//!
//! A static rule matches when every condition kind it lists holds: one of its source CIDRs, one
//! of its methods, one of its paths, and every listed header (Gateway API `HTTPRouteMatch`
//! semantics). Regular expressions are linear (`regex`) and must match the whole value. Any matching `deny` rule blocks
//! with `static_deny`, whatever the rule order; otherwise any matching `allow` rule marks the
//! request `skip_inspection` (route validation and signatures are skipped, protocol checks and
//! limits never are). Every matching `tag` rule adds its tags ([`StaticMatcher::tags`]); the
//! request is inspected as usual. A rule with source CIDRs never matches a request whose client
//! IP is unknown. IPv4-mapped IPv6 client addresses are matched as IPv4.
//!
//! Paths are matched on the canonical form. When the path resolves differently on some servers
//! ([`crate::normalize::PathIssues::AMBIGUOUS`]), a `deny` rule also matches on the alternate
//! form ([`crate::normalize::path::other_paths`]). No `allow` or `tag` rule applies to such a
//! path, nor to one whose canonical form FastWAF reached by removing dot segments or merging
//! slashes ([`crate::normalize::PathIssues::UNRESOLVED`]).

use std::net::IpAddr;
use std::sync::Arc;

use fastwaf_core::{Diagnostic, HeaderList, diag::codes};
use fastwaf_ir::{HeaderMatchType, PathMatchType, StaticAction, StaticRuleIr};
use fastwaf_rules::bounded::{BoundedRegex, StopFn, Stopped};
use ipnet::IpNet;

use crate::schema::PatternLimits;

#[derive(Clone, Debug)]
enum PathCond {
    Exact(String),
    Prefix(String),
    Regex(Arc<BoundedRegex>),
}

#[derive(Clone, Debug)]
enum ValueCond {
    Exact(Vec<u8>),
    Regex(Arc<BoundedRegex>),
}

#[derive(Clone, Debug)]
struct HeaderCond {
    name: Vec<u8>,
    value: ValueCond,
}

#[derive(Clone, Debug)]
struct StaticRule {
    name: String,
    action: StaticAction,
    tags: Vec<String>,
    cidrs: Vec<IpNet>,
    methods: Vec<Vec<u8>>,
    paths: Vec<PathCond>,
    headers: Vec<HeaderCond>,
}

/// The request facts static rules look at.
#[derive(Clone, Copy, Debug)]
pub struct StaticRequest<'a> {
    /// Client IP from the gateway.
    pub client_ip: Option<IpAddr>,
    /// Raw method.
    pub method: &'a [u8],
    /// Normalized (canonical) path.
    pub path: &'a str,
    /// The other resolutions of an ambiguous path ([`crate::normalize::path::other_paths`]);
    /// `deny` rules also match them.
    pub other_paths: &'a [String],
    /// The path as sent is its canonical form on every server (no
    /// [`crate::normalize::PathIssues::UNRESOLVED`] issue); `false` disables `allow` and `tag`
    /// rules.
    pub resolved: bool,
    /// Request headers.
    pub headers: &'a HeaderList,
}

/// What step 1 decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaticOutcome<'a> {
    /// No rule matched.
    None,
    /// A `deny` rule matched (its name).
    Deny(&'a str),
    /// An `allow` rule matched and no `deny` rule did (its name).
    Allow(&'a str),
}

/// Compiled static rules (CIDR tables via `ipnet`, method lists, path and header matchers).
#[derive(Clone, Debug, Default)]
pub struct StaticMatcher {
    rules: Vec<StaticRule>,
}

fn full_regex(pattern: &str, limits: PatternLimits) -> Option<Arc<BoundedRegex>> {
    let full = format!("^(?:{pattern})$");
    BoundedRegex::for_text(&full, limits.size_limit, limits.dfa_size_limit)
        .ok()
        .map(Arc::new)
}

fn segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return true;
    }
    match path.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

impl StaticMatcher {
    /// Compiles the policy's static rules. A regular expression that does not compile within
    /// the pattern limits is an error diagnostic (pointer into `/staticRules`).
    pub fn compile(
        rules: &[StaticRuleIr],
        limits: PatternLimits,
        diags: &mut Vec<Diagnostic>,
    ) -> Self {
        let mut out = Vec::with_capacity(rules.len());
        for (i, r) in rules.iter().enumerate() {
            let mut ok = true;
            let mut paths = Vec::new();
            for (j, p) in r.r#match.paths.iter().enumerate() {
                match p.r#type {
                    PathMatchType::Exact => paths.push(PathCond::Exact(p.value.clone())),
                    PathMatchType::PathPrefix => {
                        let v = p.value.trim_end_matches('/');
                        paths.push(PathCond::Prefix(v.to_owned()));
                    }
                    PathMatchType::RegularExpression => match full_regex(&p.value, limits) {
                        Some(re) => paths.push(PathCond::Regex(re)),
                        None => {
                            ok = false;
                            diags.push(
                                Diagnostic::error(
                                    codes::POLICY_INVALID,
                                    "static rule path regex does not compile within the limits",
                                )
                                .with_source("policy")
                                .with_pointer(format!("/staticRules/{i}/match/paths/{j}")),
                            );
                        }
                    },
                }
            }
            let mut headers = Vec::new();
            for (j, h) in r.r#match.headers.iter().enumerate() {
                let value = match h.r#type {
                    HeaderMatchType::Exact => ValueCond::Exact(h.value.as_bytes().to_vec()),
                    HeaderMatchType::RegularExpression => match full_regex(&h.value, limits) {
                        Some(re) => ValueCond::Regex(re),
                        None => {
                            ok = false;
                            diags.push(
                                Diagnostic::error(
                                    codes::POLICY_INVALID,
                                    "static rule header regex does not compile within the limits",
                                )
                                .with_source("policy")
                                .with_pointer(format!("/staticRules/{i}/match/headers/{j}")),
                            );
                            continue;
                        }
                    },
                };
                headers.push(HeaderCond {
                    name: h.name.to_ascii_lowercase().into_bytes(),
                    value,
                });
            }
            if !ok {
                continue;
            }
            out.push(StaticRule {
                name: r.name.clone(),
                action: r.action,
                tags: r.tags.clone(),
                cidrs: r.r#match.source_cidrs.iter().map(IpNet::trunc).collect(),
                methods: r
                    .r#match
                    .methods
                    .iter()
                    .map(|m| m.as_bytes().to_vec())
                    .collect(),
                paths,
                headers,
            });
        }
        StaticMatcher { rules: out }
    }

    /// True when there is nothing to match.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Number of compiled rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Step 1 for one request.
    pub fn evaluate(&self, req: &StaticRequest<'_>) -> StaticOutcome<'_> {
        self.evaluate_until(req, &|| false)
            .unwrap_or(StaticOutcome::None)
    }

    /// [`StaticMatcher::evaluate`] that gives up once `stop` returns true.
    pub fn evaluate_until(
        &self,
        req: &StaticRequest<'_>,
        stop: StopFn<'_>,
    ) -> Result<StaticOutcome<'_>, Stopped> {
        let mut allow: Option<&str> = None;
        for r in &self.rules {
            match r.action {
                StaticAction::Deny => {
                    for path in req.other_paths.iter().map(String::as_str).chain([req.path]) {
                        if r.matches(req, path, stop)? {
                            return Ok(StaticOutcome::Deny(&r.name));
                        }
                    }
                }
                StaticAction::Allow => {
                    if req.resolved && r.matches(req, req.path, stop)? {
                        allow.get_or_insert(&r.name);
                    }
                }
                StaticAction::Tag => {}
            }
        }
        Ok(allow.map_or(StaticOutcome::None, StaticOutcome::Allow))
    }

    /// The tags of every matching `tag` rule, in rule order, without duplicates; none when the
    /// path resolves differently on some servers.
    pub fn tags(&self, req: &StaticRequest<'_>) -> Vec<String> {
        self.tags_until(req, &|| false).unwrap_or_default()
    }

    /// [`StaticMatcher::tags`] that gives up once `stop` returns true.
    pub fn tags_until(
        &self,
        req: &StaticRequest<'_>,
        stop: StopFn<'_>,
    ) -> Result<Vec<String>, Stopped> {
        let mut out: Vec<String> = Vec::new();
        if !req.resolved {
            return Ok(out);
        }
        for r in &self.rules {
            if r.action == StaticAction::Tag && r.matches(req, req.path, stop)? {
                for t in &r.tags {
                    if !out.contains(t) {
                        out.push(t.clone());
                    }
                }
            }
        }
        Ok(out)
    }
}

impl StaticRule {
    fn matches(
        &self,
        req: &StaticRequest<'_>,
        path: &str,
        stop: StopFn<'_>,
    ) -> Result<bool, Stopped> {
        if !self.cidrs.is_empty() {
            let Some(ip) = req.client_ip.map(unmap) else {
                return Ok(false);
            };
            if !self.cidrs.iter().any(|n| n.contains(&ip)) {
                return Ok(false);
            }
        }
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m.as_slice() == req.method) {
            return Ok(false);
        }
        if !self.paths.is_empty() {
            let mut any = false;
            for p in &self.paths {
                any = match p {
                    PathCond::Exact(v) => path == v,
                    PathCond::Prefix(v) => segment_prefix(path, v),
                    PathCond::Regex(re) => re.is_match(path.as_bytes(), stop)?,
                };
                if any {
                    break;
                }
            }
            if !any {
                return Ok(false);
            }
        }
        for h in &self.headers {
            let mut any = false;
            for v in req.headers.get_all(&h.name) {
                any = match &h.value {
                    ValueCond::Exact(e) => v == e.as_slice(),
                    ValueCond::Regex(re) => {
                        std::str::from_utf8(v).is_ok() && re.is_match(v, stop)?
                    }
                };
                if any {
                    break;
                }
            }
            if !any {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
