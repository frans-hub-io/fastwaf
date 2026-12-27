//! External scanners of uploaded files.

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
    /// Scans the files of one request.
    fn scan(&self, files: Vec<Bytes>) -> BoxFut<'static, ScanOutcome>;
}
