//! Request → policy binding results (contract §7.1, §7.2).
//!
//! The gateway adapters (`fastwaf-dataplane`) produce a [`BindingKey`] from gateway-provided data
//! only; the snapshot's binding table resolves it to a policy digest. The result is passed to
//! [`crate::EngineHandle::begin`], so the types live in core.

use serde::{Deserialize, Serialize};

use crate::ids::Digest;

/// Gateway API route kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RouteKind {
    /// `HTTPRoute`.
    #[serde(rename = "HTTPRoute")]
    HttpRoute,
    /// `GRPCRoute`.
    #[serde(rename = "GRPCRoute")]
    GrpcRoute,
}

/// What an adapter extracted from a request to look up its policy.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BindingKey {
    /// A route (and optionally a rule index) named by the gateway.
    Route {
        /// Route kind.
        kind: RouteKind,
        /// Route namespace.
        namespace: String,
        /// Route name.
        name: String,
        /// Rule index within the route.
        rule: Option<u32>,
    },
    /// A generated glue object (TrafficPolicy, Middleware, EnvoyFilter).
    Glue {
        /// Glue object namespace.
        namespace: String,
        /// Glue object name.
        name: String,
    },
}

/// Why a request maps to no binding (metric label of `fastwaf_unmapped_requests_total`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnmappedReason {
    /// No configured adapter recognised the request.
    NoAdapter,
    /// The adapter produced a key that the binding table does not contain.
    NotBound,
    /// Gateway-provided mapping data failed strict parsing.
    MappingError,
}

impl UnmappedReason {
    /// Metric label value.
    pub fn as_str(self) -> &'static str {
        match self {
            UnmappedReason::NoAdapter => "no_adapter",
            UnmappedReason::NotBound => "not_bound",
            UnmappedReason::MappingError => "mapping_error",
        }
    }
}

/// Result of resolving a request against the binding table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingResolution {
    /// The request runs the policy with this digest.
    Bound {
        /// The key that matched.
        key: BindingKey,
        /// Digest of the effective `PolicyIr`.
        policy: Digest,
    },
    /// The gateway named a known route that no policy covers at any level; the request passes.
    /// Gateways with one filter for all their routes send such requests too.
    NoPolicy {
        /// The route.
        key: BindingKey,
    },
    /// The gateway's mapping data names a route with a policy but cannot be verified; the
    /// request is refused.
    Refused {
        /// Why.
        reason: UnmappedReason,
    },
    /// The request runs the installation's unmapped action (ADR-07).
    Unmapped {
        /// Why no binding matched.
        reason: UnmappedReason,
    },
}
