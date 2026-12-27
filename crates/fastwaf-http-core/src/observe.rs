//! Answers as the client gets them, for operators who watch the traffic.

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;

use http::{Method, StatusCode};

use crate::canonical::{ConnectionInfo, RawRequest};

/// The answer to one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answered {
    /// The client, or the peer when the request ended before the client was known.
    pub client: IpAddr,
    /// Method; empty when the request line could not be read.
    pub method: String,
    /// Host as sent; empty when it could not be read.
    pub host: String,
    /// Path as sent, without the query.
    pub path: String,
    /// Status of the answer.
    pub status: StatusCode,
    /// Why the proxy itself answered; `None` for an answer of the backend or the inspection.
    pub reason: Option<Cow<'static, str>>,
}

/// Gets every answer while somebody watches.
pub trait Observer: Send + Sync {
    /// Called once per request, when the head of the answer is known. It must not block.
    fn answered(&self, answer: Answered);
}

/// The observation of one request; does nothing while nobody watches.
#[derive(Default)]
pub(crate) struct Watch(Option<(Arc<dyn Observer>, Answered)>);

impl Watch {
    pub(crate) fn new(
        observer: Option<Arc<dyn Observer>>,
        conn: &ConnectionInfo,
        raw: &RawRequest,
    ) -> Self {
        Watch(observer.map(|o| {
            let host = raw.headers.get(http::header::HOST);
            let host = host.map(|h| String::from_utf8_lossy(h.as_bytes()).into_owned());
            let answer = Answered {
                client: conn.peer.ip(),
                method: raw.method.as_str().to_owned(),
                host: without_user(raw.authority.clone().or(host).unwrap_or_default()),
                path: path(&raw.target),
                status: StatusCode::OK,
                reason: None,
            };
            (o, answer)
        }))
    }

    /// The request is routed: its client is known, and its inspection takes over.
    pub(crate) fn routed(
        &mut self,
        client: IpAddr,
        observer: impl FnOnce() -> Option<Arc<dyn Observer>>,
    ) {
        if let Some((o, answer)) = &mut self.0 {
            answer.client = client;
            if let Some(next) = observer() {
                *o = next;
            }
        }
    }

    /// Why the proxy answers itself.
    pub(crate) fn note(&mut self, reason: &'static str) {
        if let Some((_, answer)) = &mut self.0 {
            answer.reason = Some(reason.into());
        }
    }

    /// Like [`Watch::note`], for a reason that is written only when somebody watches.
    pub(crate) fn note_with(&mut self, reason: impl FnOnce() -> String) {
        if let Some((_, answer)) = &mut self.0 {
            answer.reason = Some(reason().into());
        }
    }

    /// The inspection answers and reports it itself.
    pub(crate) fn forget(&mut self) {
        self.0 = None;
    }

    pub(crate) fn answered(self, status: StatusCode) {
        if let Some((o, mut answer)) = self.0 {
            answer.status = status;
            o.answered(answer);
        }
    }
}

/// An authority without `user:password@`.
fn without_user(authority: String) -> String {
    match authority.rsplit_once('@') {
        Some((_, host)) => host.to_owned(),
        None => authority,
    }
}

/// A request that ended before it could be routed.
pub(crate) fn unread(
    observer: Option<Arc<dyn Observer>>,
    conn: &ConnectionInfo,
    request: Option<(&Method, &http::Uri)>,
    status: StatusCode,
    reason: impl std::fmt::Display,
) {
    if let Some(o) = observer {
        o.answered(Answered {
            client: conn.peer.ip(),
            method: request.map_or_else(String::new, |(m, _)| m.as_str().to_owned()),
            host: request
                .and_then(|(_, u)| u.authority())
                .map_or_else(String::new, |a| without_user(a.as_str().to_owned())),
            path: request.map_or_else(String::new, |(_, u)| u.path().to_owned()),
            status,
            reason: Some(reason.to_string().into()),
        });
    }
}

/// The path of a request target, without scheme, authority and query.
fn path(target: &str) -> String {
    let target = target.split(['?', '#']).next().unwrap_or_default();
    match target.split_once("://") {
        Some((_, rest)) if !target.starts_with('/') => {
            rest.find('/').map_or("/", |at| &rest[at..]).to_owned()
        }
        _ => target.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_path_holds_no_query_and_no_user() {
        assert_eq!(super::path("/a/b?token=1"), "/a/b");
        assert_eq!(super::path("http://u:p@a.example/x?y"), "/x");
        assert_eq!(super::path("http://a.example?y=1"), "/");
        assert_eq!(super::path("/r/http://b"), "/r/http://b");
        assert_eq!(super::path("*"), "*");
    }
}
