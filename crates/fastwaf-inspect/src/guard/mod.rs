//! Request guards, checked before the rate limits:
//!
//! - [`reputation`]: the client address against a compiled address set (`ip-reputation`);
//! - [`geo`]: the country and network of the client (`geo`);
//! - [`fingerprint`]: the TLS fingerprint of the client (`tls-fingerprint`);
//! - [`bots`]: rules for automated clients (`bot-protection`);
//! - [`csrf`]: requests that another site makes a browser send;
//! - [`discovery`]: the endpoints of an API as its traffic shows them (`api-discovery`);
//! - [`files`]: uploaded files through an external scanner (`file-scan`);
//! - [`webhooks`]: signed requests of other services (`webhooks`);
//! - [`login`]: limits on failed logins (`login-protection`);
//! - [`access`]: what a caller may reach (`access-control`);
//! - [`adaptive`]: layer-7 protection against a learned baseline (`adaptive-protection`).

pub mod access;
pub mod adaptive;
pub mod bots;
pub mod csrf;
pub mod discovery;
pub mod files;
pub mod fingerprint;
pub mod geo;
pub mod login;
pub mod reputation;
pub mod webhooks;

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};

use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompileError, Diagnostic, Digest, GuardDecision, GuardHit, PluginRegistry, Reason,
};
use fastwaf_ir::plugins::ReputationActionIr;

/// Registers the guards.
pub fn register(registry: &mut PluginRegistry) {
    registry.guards.push(Arc::new(reputation::IpReputation));
    registry.guards.push(Arc::new(geo::Geo));
    registry.guards.push(Arc::new(fingerprint::TlsFingerprint));
    registry.guards.push(Arc::new(discovery::ApiDiscovery));
    registry.guards.push(Arc::new(csrf::Csrf));
    registry.guards.push(Arc::new(webhooks::Webhooks));
    registry.guards.push(Arc::new(files::FileScan));
    registry.guards.push(Arc::new(bots::BotProtection));
    registry.guards.push(Arc::new(access::AccessControl));
    registry.guards.push(Arc::new(login::LoginProtection));
    registry.guards.push(Arc::new(adaptive::AdaptiveProtection));
}

/// True for a tag that may go into `X-Fastwaf-Tags`.
fn valid_tag(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 64
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
}

/// Whether `path` is `pattern`, or begins with it when it ends in `*`.
fn path_matches(pattern: &str, path: &[u8]) -> bool {
    match pattern.strip_suffix('*') {
        Some(p) => path.starts_with(p.as_bytes()),
        None => path == pattern.as_bytes(),
    }
}

/// [`path_matches`] for a rule that restricts: also for the path as other servers resolve it,
/// in any letter case and with a slash at the end.
pub(crate) fn restricts(pattern: &str, tx: &fastwaf_core::TxView<'_>) -> bool {
    let same = |path: &[u8]| {
        let (p, prefix) = match pattern.strip_suffix('*') {
            Some(p) => (p.as_bytes(), true),
            None => (pattern.as_bytes(), false),
        };
        let bare = |s: &'_ [u8]| s.len() - usize::from(s.len() > 1 && s.ends_with(b"/"));
        if prefix {
            path.get(..p.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(p))
        } else {
            path[..bare(path)].eq_ignore_ascii_case(&p[..bare(p)])
        }
    };
    same(tx.path) || tx.other_paths.iter().any(|p| same(p.as_bytes()))
}

pub(crate) fn invalid_rule(plugin: &str, m: impl std::fmt::Display) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::error(
        codes::POLICY_INVALID,
        format!("{plugin}: {m}"),
    ))
}

/// A rule with an action.
trait Acting {
    /// What the audit log shows.
    fn id(&self) -> &str;
    fn action(&self) -> &ReputationActionIr;
}

/// Checks the tags of `rules` and puts those that block first.
fn order<R: Acting>(plugin: &str, rules: &mut [R]) -> Result<(), CompileError> {
    for r in rules.iter() {
        if matches!(r.action(), ReputationActionIr::Tag(t) if !valid_tag(t)) {
            return Err(invalid_rule(plugin, format!("{}: not a valid tag", r.id())));
        }
    }
    rules.sort_by_key(|r| *r.action() != ReputationActionIr::Block);
    Ok(())
}

/// Does what every rule of `matching` says; the first that blocks ends it.
fn react<'a, R: Acting + 'a>(
    matching: impl Iterator<Item = &'a R>,
    family: &'static str,
    reason: Reason,
    code: &'static str,
) -> GuardDecision {
    let mut hits = Vec::new();
    for r in matching {
        let mut hit = GuardHit {
            rule: r.id().to_owned(),
            family,
            score: 0,
            tag: None,
        };
        match r.action() {
            ReputationActionIr::Block => {
                return GuardDecision::Deny {
                    hit,
                    reason,
                    code,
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

/// Adds the hits of `more`; a refusal wins.
pub(crate) fn join(a: GuardDecision, b: GuardDecision) -> GuardDecision {
    match (a, b) {
        (GuardDecision::Pass, b) => b,
        (a, GuardDecision::Pass) => a,
        (GuardDecision::Note(mut a), GuardDecision::Note(b)) => {
            a.extend(b);
            GuardDecision::Note(a)
        }
        (a @ GuardDecision::Deny { .. }, _) => a,
        (_, b) => b,
    }
}

/// Values shared by every policy (and by the next snapshot) that names the same object.
pub(crate) struct Shared<T>(LazyLock<Mutex<HashMap<String, Weak<T>>>>);

impl<T> Shared<T> {
    pub(crate) const fn new() -> Self {
        Shared(LazyLock::new(|| Mutex::new(HashMap::new())))
    }

    pub(crate) fn get<E>(
        &self,
        key: &Digest,
        make: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, E> {
        let key = key.to_string();
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(v) = all.get(&key).and_then(Weak::upgrade) {
            return Ok(v);
        }
        all.retain(|_, v| v.strong_count() > 0);
        let v = Arc::new(make()?);
        all.insert(key, Arc::downgrade(&v));
        Ok(v)
    }
}
