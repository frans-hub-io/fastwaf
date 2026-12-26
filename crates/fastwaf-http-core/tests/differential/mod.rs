//! The boundaries of the strict framing filter against those of hyper.
//!
//! The bytes go through the filter whole and in small pieces, which must agree. Every request
//! the filter accepted completely must then be seen by hyper with the same method and
//! body, both in the original bytes and in what the filter writes for hyper.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bytes::{Bytes, BytesMut};
use fastwaf_http_core::framing::{FramingFilter, FramingOptions, HeadLimits, Step};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::AsyncWriteExt;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    method: String,
    target: String,
    body: Vec<u8>,
}

struct Filtered {
    /// Requests whose end was reached.
    complete: Vec<Seen>,
    /// The bytes of the input those requests take.
    taken: usize,
    /// What the filter wrote for them.
    written: Vec<u8>,
}

fn unchunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(at) = data.windows(2).position(|w| w == b"\r\n") {
        let size = std::str::from_utf8(&data[..at]).expect("a chunk size");
        let size = usize::from_str_radix(size, 16).expect("a chunk size");
        if size == 0 {
            break;
        }
        out.extend_from_slice(&data[at + 2..at + 2 + size]);
        data = &data[at + 4 + size..];
    }
    out
}

fn filter(data: &[u8], piece: usize) -> Filtered {
    let mut f = FramingFilter::new(FramingOptions::default(), HeadLimits::default());
    let mut input = BytesMut::new();
    let mut r = Filtered {
        complete: Vec::new(),
        taken: 0,
        written: Vec::new(),
    };
    let mut fed = 0;
    let mut open: Option<(Seen, bool, Vec<u8>, BytesMut)> = None;
    let mut out = BytesMut::new();
    let mut last = false;
    for part in data.chunks(piece) {
        input.extend_from_slice(part);
        fed += part.len();
        loop {
            let step = f.push(&mut input, &mut out);
            if let Some((_, _, body, _)) = &mut open {
                body.extend_from_slice(&out.split());
            }
            let ended = match step {
                Err(_) | Ok(Step::Tunnel) => return r,
                Ok(Step::NeedMore) => break,
                Ok(Step::End) => true,
                Ok(Step::Head(head)) => {
                    if head.websocket {
                        return r;
                    }
                    let seen = Seen {
                        method: head.method.to_string(),
                        target: head.target.clone(),
                        body: Vec::new(),
                    };
                    let mut framing = BytesMut::new();
                    head.write_framing(&mut framing);
                    let chunked = head.headers.contains_key("transfer-encoding");
                    last = head.close;
                    open = Some((seen, chunked, Vec::new(), framing));
                    if f.at_head() {
                        finish(&mut r, open.take(), fed - input.len());
                    }
                    false
                }
            };
            if ended {
                finish(&mut r, open.take(), fed - input.len());
            }
            if last && open.is_none() {
                return r;
            }
        }
    }
    r
}

fn finish(r: &mut Filtered, open: Option<(Seen, bool, Vec<u8>, BytesMut)>, taken: usize) {
    let (mut seen, chunked, body, framing) = open.expect("a head before its end");
    r.written.extend_from_slice(&framing);
    r.written.extend_from_slice(&body);
    seen.body = if chunked { unchunk(&body) } else { body };
    r.complete.push(seen);
    r.taken = taken;
}

struct Empty;

impl Body for Empty {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        std::task::Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }
}

fn hyper_sees(data: &[u8]) -> Vec<Seen> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let service = hyper::service::service_fn(move |request: Request<Incoming>| {
        let log = Arc::clone(&log);
        async move {
            let (parts, mut body) = request.into_parts();
            let mut all = Vec::new();
            while let Some(f) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await
            {
                match f {
                    Ok(f) => all.extend_from_slice(&f.into_data().unwrap_or_default()),
                    Err(_) => return Ok(Response::new(Empty)),
                }
            }
            log.lock().expect("the log").push(Seen {
                method: parts.method.to_string(),
                target: parts.uri.to_string(),
                body: all,
            });
            Ok::<_, Infallible>(Response::new(Empty))
        }
    });
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime")
        .block_on(async {
            let (mut client, server) = tokio::io::duplex(1 << 20);
            client.write_all(data).await.expect("room for the input");
            client.shutdown().await.expect("an open pipe");
            let _ = hyper::server::conn::http1::Builder::new()
                .half_close(true)
                .header_read_timeout(None)
                .serve_connection(TokioIo::new(server), service)
                .await;
        });
    seen.lock().expect("the log").clone()
}

/// Panics when the filter and hyper read `data` differently; returns the complete requests.
pub fn compare(data: &[u8]) -> usize {
    if data.is_empty() || data.len() > 64 * 1024 {
        return 0;
    }
    let whole = filter(data, data.len());
    let pieces = filter(data, 1 + usize::from(data[0]) % 7);
    assert_eq!(whole.complete, pieces.complete);
    assert_eq!(
        (whole.taken, &whole.written),
        (pieces.taken, &pieces.written)
    );
    if whole.complete.is_empty() {
        return 0;
    }

    // The filter leaves the target to canonicalisation, which encodes or refuses what hyper
    // would not parse. In the written form below hyper never sees the target.
    let parsed = |s: &Seen| s.target.parse::<http::Uri>().is_ok();
    if whole.complete.iter().all(parsed) {
        let raw = hyper_sees(&data[..whole.taken]);
        assert_eq!(
            raw.len(),
            whole.complete.len(),
            "hyper sees other boundaries"
        );
        for (theirs, ours) in raw.iter().zip(&whole.complete) {
            assert_eq!((&theirs.method, &theirs.body), (&ours.method, &ours.body));
        }
    }

    let clean = hyper_sees(&whole.written);
    assert_eq!(
        clean.len(),
        whole.complete.len(),
        "the written form differs"
    );
    for (theirs, ours) in clean.iter().zip(&whole.complete) {
        assert_eq!((&theirs.method, &theirs.body), (&ours.method, &ours.body));
    }
    whole.complete.len()
}
