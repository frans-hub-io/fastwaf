//! External scanners of uploaded files.

use std::net::IpAddr;

use bytes::Bytes;

use crate::plugin::BoxFut;

/// What a scanner says about the files of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanOutcome {
    /// Nothing was found.
    Clean,
    /// Something was found, with the scanner's name for it.
    Found(String),
    /// The scanner gave no answer.
    Failed,
}

/// An external scanner. It bounds its own time.
pub trait FileScanner: std::fmt::Debug + Send + Sync {
    /// Scans the files of one request of `client`, which shares the scanner with others.
    fn scan(&self, client: Option<IpAddr>, files: Vec<Bytes>) -> BoxFut<'static, ScanOutcome>;
}
