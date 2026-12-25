//! Compression of responses over loopback.

mod common;

use std::io::Read as _;
use std::sync::atomic::Ordering;

use common::*;
use fastwaf_http_core::{BodyMode, Compression, Filter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn start(response: &'static str, compression: Compression) -> Running {
    let (backend, _) = h1_backend(response).await;
    let mut r = rule(backend, BodyMode::Stream);
    r.filters = vec![Filter::Compress(compression)];
    Setup::default().start_with(table(vec![r])).await
}

fn small() -> Compression {
    Compression {
        min_bytes: 4,
        ..Compression::default()
    }
}

async fn get(p: &Running, method: &str, accept: &str) -> (String, Vec<u8>) {
    let mut c = p.connect().await;
    let request = format!(
        "{method} / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nAccept-Encoding: {accept}\r\n\r\n"
    );
    c.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).await.unwrap();
    let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let body = out.split_off(end);
    (String::from_utf8(out).unwrap().to_lowercase(), body)
}

fn unchunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let end = body.windows(2).position(|w| w == b"\r\n").unwrap();
        let n = usize::from_str_radix(std::str::from_utf8(&body[..end]).unwrap(), 16).unwrap();
        if n == 0 {
            return out;
        }
        out.extend(&body[end + 2..end + 2 + n]);
        body = &body[end + 4 + n..];
    }
}

const PAGE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"v1\"\r\nAccept-Ranges: bytes\r\nContent-Length: 20\r\n\r\naaaaaaaaaabbbbbbbbbb";

#[tokio::test]
async fn responses_are_encoded_and_described() {
    let p = start(PAGE, small()).await;
    p.budget.limit.store(2_000_000, Ordering::SeqCst);
    for accept in ["gzip", "br"] {
        let (head, body) = get(&p, "GET", accept).await;
        assert!(
            head.contains(&format!("content-encoding: {accept}")),
            "{head}"
        );
        assert!(head.contains("etag: w/\"v1\"") && head.contains("vary: accept-encoding"));
        assert!(!head.contains("content-length") && !head.contains("accept-ranges"));
        let body = unchunk(&body);
        let mut text = String::new();
        if accept == "br" {
            let mut d = brotli::Decompressor::new(&body[..], 4096);
            d.read_to_string(&mut text).unwrap();
        } else {
            let mut d = flate2::read::GzDecoder::new(&body[..]);
            d.read_to_string(&mut text).unwrap();
        }
        assert_eq!(text, "aaaaaaaaaabbbbbbbbbb");
    }
    let (head, body) = get(&p, "GET", "identity").await;
    assert!(head.contains("vary: accept-encoding") && head.contains("content-length: 20"));
    assert!(head.contains("etag: \"v1\"") && !head.contains("content-encoding"));
    assert_eq!(body.len(), 20);
    p.wait_ends(3).await;
    assert_eq!(p.budget.used.load(Ordering::SeqCst), 0);

    // Without memory for an encoder the response is sent as it is.
    p.budget.limit.store(300_000, Ordering::SeqCst);
    let (head, body) = get(&p, "GET", "gzip").await;
    assert!(!head.contains("content-encoding") && body.len() == 20);
}

#[tokio::test]
async fn what_must_not_be_encoded_is_left_alone() {
    for extra in [
        "Set-Cookie: a=b\r\n",
        "Cache-Control: private\r\n",
        "Cache-Control: no-store\r\n",
        "Cache-Control: no-transform\r\n",
        "Content-Encoding: zstd\r\n",
        "Content-Range: bytes 0-19/50\r\n",
    ] {
        let page = PAGE.replace("Accept-Ranges: bytes\r\n", extra);
        let p = start(Box::leak(page.into_boxed_str()), small()).await;
        let (head, body) = get(&p, "GET", "gzip, br").await;
        assert!(
            !head.contains("vary") && head.contains("etag: \"v1\""),
            "{head}"
        );
        assert_eq!(body, b"aaaaaaaaaabbbbbbbbbb");
    }
    let p = start(PAGE, Compression::default()).await;
    assert_eq!(get(&p, "GET", "gzip").await.1.len(), 20);
    let page = PAGE.replace("ETag", "Set-Cookie: a=b\r\nETag");
    let sensitive = Compression {
        sensitive: true,
        ..small()
    };
    let p = start(Box::leak(page.into_boxed_str()), sensitive).await;
    assert!(
        get(&p, "GET", "gzip")
            .await
            .0
            .contains("content-encoding: gzip")
    );
}

#[tokio::test]
async fn a_response_in_parts_arrives_in_parts() {
    let (backend, socket) = manual_backend().await;
    let mut r = rule(backend, BodyMode::Stream);
    r.filters = vec![Filter::Compress(small())];
    let p = Setup::default().start_with(table(vec![r])).await;
    let mut c = p.connect().await;
    c.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n")
        .await
        .unwrap();
    let (mut b, _) = socket.accept().await.unwrap();
    read_until(&mut b, "\r\n\r\n").await;
    b.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n",
    )
    .await
    .unwrap();
    read_until(&mut c, "\r\n\r\n").await;
    let mut d = flate2::write::GzDecoder::new(Vec::new());
    while d.get_ref() != b"first" {
        let size = read_until(&mut c, "\r\n").await;
        let n = usize::from_str_radix(size.trim(), 16).unwrap();
        let mut data = vec![0; n + 2];
        c.read_exact(&mut data).await.unwrap();
        std::io::Write::write_all(&mut d, &data[..n]).unwrap();
        std::io::Write::flush(&mut d).unwrap();
    }
    // A backend that breaks off must not look like a complete response.
    drop(b);
    let mut rest = Vec::new();
    let _ = c.read_to_end(&mut rest).await;
    assert!(!rest.ends_with(b"0\r\n\r\n"));
}
