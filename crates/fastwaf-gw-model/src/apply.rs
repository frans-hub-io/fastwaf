//! Building a [`crate::GatewaySnapshot`] from a verified gateway manifest and its objects:
//! decode, [`crate::ir::validate`], compile policies (reused by digest), compile listener TLS.
//!
//! Track B owns this module; track 0 left it empty.
