//! Downloads that FastWAF makes: one HTTPS file or the layers of one OCI artifact.
//!
//! Every connection goes through [`net::NetPolicy`]: HTTPS only unless the settings allow `http`,
//! private and other non-public addresses refused unless listed in `allowedCIDRs` (checked after
//! DNS resolution and for IP literals), redirects only to the same scheme and to permitted
//! addresses, no proxy, timeouts, and a size cap on every body. Credentials go only to the origin
//! they are for ([`auth::Scoped`]), and [`signature`] checks detached signatures offline.

pub mod auth;
pub mod net;
pub mod oci;
pub mod pull;
pub mod signature;

pub use reqwest;
