//! The hosts of a listener: which settings and routes serve a request.

use std::collections::HashMap;
use std::sync::Arc;

use crate::proxy::ListenerOptions;
use crate::routes::{RouteTable, parse_hostname};

/// The part of a [`Listener`](crate::Listener) that serves some hosts, with its own routes.
#[derive(Clone, Debug)]
pub struct HostScope {
    /// An exact hostname or `*.suffix`; `None` serves the hosts no other scope serves.
    pub hostname: Option<String>,
    /// The settings that apply once the host of a request is known: path normalisation, client
    /// address and the time limits of a request.
    pub options: Arc<ListenerOptions>,
    /// The routes.
    pub routes: Arc<RouteTable>,
}

/// Why scopes cannot be used.
#[derive(Debug, thiserror::Error)]
#[error("listener hostname {hostname:?}: {reason}")]
pub struct ScopeError {
    /// The hostname; empty for the scope without one.
    pub hostname: String,
    /// What is wrong.
    pub reason: &'static str,
}

#[derive(Debug, Default)]
pub(crate) struct Scopes {
    exact: HashMap<String, Arc<HostScope>>,
    /// Suffixes with their leading dot, longest first.
    wildcard: Vec<(String, Arc<HostScope>)>,
    any: Option<Arc<HostScope>>,
}

impl Scopes {
    pub(crate) fn one(options: Arc<ListenerOptions>, routes: RouteTable) -> Self {
        Scopes {
            any: Some(Arc::new(HostScope {
                hostname: None,
                options,
                routes: Arc::new(routes),
            })),
            ..Scopes::default()
        }
    }

    pub(crate) fn compile(scopes: Vec<HostScope>) -> Result<Self, ScopeError> {
        let mut out = Scopes::default();
        for scope in scopes {
            let scope = Arc::new(scope);
            let name = scope.hostname.as_deref();
            let error = |reason| ScopeError {
                hostname: name.unwrap_or_default().to_owned(),
                reason,
            };
            let taken = match name {
                None => out.any.replace(Arc::clone(&scope)).is_some(),
                Some(name) => match parse_hostname(name).ok_or_else(|| error("invalid"))? {
                    (false, host) => out.exact.insert(host, Arc::clone(&scope)).is_some(),
                    (true, host) => {
                        let suffix = format!(".{host}");
                        let taken = out.wildcard.iter().any(|w| w.0 == suffix);
                        out.wildcard.push((suffix, Arc::clone(&scope)));
                        taken
                    }
                },
            };
            if taken {
                return Err(error("used by two scopes"));
            }
        }
        out.wildcard.sort_by_key(|w| std::cmp::Reverse(w.0.len()));
        Ok(out)
    }

    pub(crate) fn find(&self, host: &str) -> Option<Arc<HostScope>> {
        let wildcard = || {
            let mut all = self.wildcard.iter();
            all.find(|(suffix, _)| host.len() > suffix.len() && host.ends_with(suffix.as_str()))
        };
        self.exact
            .get(host)
            .or_else(|| wildcard().map(|w| &w.1))
            .or(self.any.as_ref())
            .cloned()
    }
}
