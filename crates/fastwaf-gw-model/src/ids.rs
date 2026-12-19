//! Listener and route identifiers of a gateway snapshot.
//!
//! The controller assigns them per Gateway. They are unique within one snapshot and serialise
//! as plain numbers.

use std::fmt;

/// A listener of the Gateway, unique within a snapshot.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct ListenerId(pub u32);

/// A route attached to the Gateway, unique within a snapshot.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct RouteId(pub u32);

impl fmt::Display for ListenerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "listener/{}", self.0)
    }
}

impl fmt::Display for RouteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "route/{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_plain_numbers() {
        assert_eq!(serde_json::to_string(&ListenerId(7)).unwrap(), "7");
        assert_eq!(serde_json::from_str::<RouteId>("3").unwrap(), RouteId(3));
        assert_eq!(ListenerId(2).to_string(), "listener/2");
        assert_eq!(RouteId(9).to_string(), "route/9");
        assert!(RouteId(1) < RouteId(2));
    }
}
