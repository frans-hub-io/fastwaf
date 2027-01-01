//! What the requests of one client hold stays within its share of the memory budget, in every
//! version of HTTP, and other clients are served meanwhile.

mod common;
#[path = "common/site.rs"]
mod site;
#[path = "common/words.rs"]
mod words;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use fastwaf_dataplane::live::Received;
use fastwaf_gw_model::http::*;
use fastwaf_gw_model::ir::*;
use fastwaf_gw_proxy::Proxy;
use fastwaf_http_core::http3_client::Client;
use fastwaf_ir::{ExtensionIr, ResponseBodyMode, ResponseIr};
use site::Site;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[global_allocator]
static HEAP: fastwaf_heapstats::Counting = fastwaf_heapstats::Counting;

const BUDGET: u64 = 64 << 20;
const SHARE: u64 = BUDGET / 4;
/// An answer that no buffer on the way can take.
const LARGE: usize = 4 << 20;
const READER: u8 = 7;
const OTHER: u8 = 9;
const HOST: &str = "a.example.com";

/// The heap belongs to the whole process, so the tests take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn heap() -> u64 {
    fastwaf_heapstats::live().0
}

/// Answers `/small` with two bytes and everything else with [`LARGE`] bytes.
async fn downloads() -> SocketAddr {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                static PART: [u8; 65536] = [b'z'; 65536];
                let mut raw = Vec::new();
                loop {
                    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read_buf(&mut raw).await {
                            Ok(n) if n > 0 => {}
                            _ => return,
                        }
                    }
                    let small = raw.windows(6).any(|w| w == b"/small");
                    raw.clear();
                    let size = if small { 2 } else { LARGE };
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {size}\r\n\r\n");
                    let mut sent = s.write_all(head.as_bytes()).await;
                    for _ in 0..size.div_ceil(PART.len()) {
                        if sent.is_ok() {
                            sent = s.write_all(&PART[..size.min(PART.len())]).await;
                        }
                    }
                    if sent.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

struct Setup {
    proxy: Proxy,
    http: u16,
    https: u16,
    heap: u64,
}

async fn setup() -> Setup {
    setup_with(downloads().await, |_| {}).await
}

/// `tune` changes the site before it is applied.
async fn setup_with(to: SocketAddr, tune: impl FnOnce(&mut Site)) -> Setup {
    let mut waf = fastwaf_gw_proxy::WafOptions {
        plugins: words::registry(),
        ..fastwaf_gw_proxy::WafOptions::default()
    };
    // No verdict here is about time, also on a busy machine.
    waf.config.evaluation.queue_timeout_millis = 60_000;
    waf.config.evaluation.wall_ceiling_millis = 600_000;
    let (proxy, _) = start_proxy_with(waf);
    let (http, https) = (free_port(), free_port());
    let mut site = Site::new();
    site.world.settings.budget.pod_bytes = Some(BUDGET);
    site.http_listener(1, http, L4Protocol::Http, Some(HOST));
    site.route(1, "plain", 1, HOST, to);
    site.http_listener(2, https, L4Protocol::Https, Some(HOST));
    let cert = site.world.cert("a");
    site.world.terminate(2, vec![cert]);
    let l = site.world.listener_mut(2);
    l.http.as_mut().unwrap().http3 = Some(Http3Ir::default());
    site.route(2, "secure", 2, HOST, to);
    tune(&mut site);
    site.apply(&proxy).await;
    let s = Setup {
        proxy,
        http,
        https,
        heap: 0,
    };
    for _ in 0..3 {
        s.other_is_served("before").await;
    }
    Setup { heap: heap(), ..s }
}

impl Setup {
    fn used(&self) -> u64 {
        self.proxy.ctx.budget.used()
    }

    async fn other_is_served(&self, when: &str) {
        let asked = async {
            let mut c = connect_from(OTHER, self.http).await;
            let head = format!("GET /small HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
            c.write_all(head.as_bytes()).await.unwrap();
            let mut answer = String::new();
            let _ = c.read_to_string(&mut answer).await;
            answer
        };
        let answer = tokio::time::timeout(Duration::from_secs(5), asked).await;
        let answer = answer.unwrap_or_default();
        assert!(answer.starts_with("HTTP/1.1 200"), "{when}: {answer:?}");
    }

    /// Nothing more is held than one client may, by the count and in the heap. The heap has the
    /// test's own sockets and the scripted backend as well.
    fn holds_its_share(&self, when: &str) {
        let (used, grown) = (self.used(), heap().saturating_sub(self.heap));
        println!(
            "{when}: {} KiB reserved, heap +{} KiB",
            used / 1024,
            grown / 1024
        );
        assert!(used <= SHARE + (1 << 20), "{when}: {used} reserved");
        assert!(grown <= SHARE + SHARE / 4, "{when}: the heap grew {grown}");
    }

    async fn everything_is_given_back(&self) {
        eventually("the memory is free", Duration::from_secs(10), || {
            self.used() == 0
        })
        .await;
    }
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = u32::try_from(payload.len()).unwrap().to_be_bytes()[1..].to_vec();
    f.extend([kind, flags]);
    f.extend(stream.to_be_bytes());
    f.extend(payload);
    f
}

/// A `GET` with END_STREAM and END_HEADERS, or an upload that never ends.
fn get(stream: u32, path: &str, upload: bool) -> Vec<u8> {
    let mut block = vec![if upload { 0x83 } else { 0x82 }, 0x86];
    for (name, value) in [(4_u8, path), (1, HOST)] {
        block.extend([name, u8::try_from(value.len()).unwrap()]);
        block.extend(value.as_bytes());
    }
    frame(1, if upload { 4 } else { 5 }, stream, &block)
}

/// An HTTP/2 client that counts the answers and otherwise ignores what comes.
struct H2 {
    write: tokio::net::tcp::OwnedWriteHalf,
    ok: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    _reading: tokio::task::JoinSet<()>,
}

impl H2 {
    async fn open(from: u8, port: u16, window: u32) -> H2 {
        let (mut read, mut write) = connect_from(from, port).await.into_split();
        let _ = write.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
        let mut settings = vec![0, 4];
        settings.extend(window.to_be_bytes());
        let _ = write.write_all(&frame(4, 0, 0, &settings)).await;
        let ok = Arc::new(AtomicUsize::new(0));
        let refused = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let mut reading = tokio::task::JoinSet::new();
        let (good, bad, end) = (Arc::clone(&ok), Arc::clone(&refused), Arc::clone(&closed));
        reading.spawn(async move {
            let mut head = [0; 9];
            while read.read_exact(&mut head).await.is_ok() {
                let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
                let mut payload = vec![0; length as usize];
                if read.read_exact(&mut payload).await.is_err() {
                    break;
                }
                if head[3] == 1 {
                    // 200 is entry 8 of the static table.
                    let counter = if payload[0] == 0x88 { &good } else { &bad };
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
            end.store(true, Ordering::Relaxed);
        });
        H2 {
            write,
            ok,
            refused,
            closed,
            _reading: reading,
        }
    }

    async fn send(&mut self, bytes: &[u8]) {
        let _ = self.write.write_all(bytes).await;
    }

    fn done(&self, n: usize) -> bool {
        self.closed.load(Ordering::Relaxed)
            || self.ok.load(Ordering::Relaxed) + self.refused.load(Ordering::Relaxed) >= n
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http2_answers_nobody_reads_stay_within_the_share() {
    let _turn = TURN.lock().await;
    let s = setup().await;
    let mut held = Vec::new();
    for n in 0..12 {
        let mut c = H2::open(READER, s.http, 0).await;
        for i in 0..100 {
            c.send(&get(1 + 2 * i, "/large", false)).await;
        }
        eventually("the answers", Duration::from_secs(10), || c.done(100)).await;
        held.push(c);
        tokio::time::sleep(Duration::from_millis(100)).await;
        s.holds_its_share(&format!("{} HTTP/2 connections", n + 1));
        s.other_is_served("while HTTP/2 answers wait").await;
    }
    let sum = |f: fn(&H2) -> &AtomicUsize| -> usize {
        held.iter().map(|c| f(c).load(Ordering::Relaxed)).sum()
    };
    let (ok, refused) = (sum(|c| &c.ok), sum(|c| &c.refused));
    println!("{ok} answers, {refused} refusals");
    assert!(ok >= 50, "{ok}");
    assert!(refused > 0);
    drop(held);
    s.everything_is_given_back().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_that_wait_for_the_socket_count_until_they_are_written() {
    let _turn = TURN.lock().await;
    let s = setup().await;
    let mut held = Vec::new();
    for n in 0..12 {
        // The windows are open, but the client reads nothing from its socket.
        let mut c = connect_from(READER, s.http).await;
        c.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        let mut settings = vec![0, 4];
        settings.extend(0x7fff_ffff_u32.to_be_bytes());
        let _ = c.write_all(&frame(4, 0, 0, &settings)).await;
        let _ = c
            .write_all(&frame(8, 0, 0, &0x7fff_0000_u32.to_be_bytes()))
            .await;
        for i in 0..100 {
            let _ = c.write_all(&get(1 + 2 * i, "/large", false)).await;
        }
        held.push(c);
        tokio::time::sleep(Duration::from_millis(400)).await;
        s.holds_its_share(&format!("{} silent HTTP/2 connections", n + 1));
        s.other_is_served("while a socket is full").await;
    }
    drop(held);
    s.everything_is_given_back().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http2_uploads_count_for_the_client_and_idle_connections_take_no_window() {
    let _turn = TURN.lock().await;
    let s = setup().await;
    let mut held = Vec::new();
    for _ in 0..30 {
        held.push(H2::open(READER, s.http, 65535).await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(held.iter().all(|c| !c.closed.load(Ordering::Relaxed)));
    s.holds_its_share("idle HTTP/2 connections");
    for c in &mut held {
        for i in 0..100 {
            c.send(&get(1 + 2 * i, "/upload", true)).await;
            c.send(&frame(0, 0, 1 + 2 * i, &[b'a'; 1000])).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.holds_its_share("uploads without an end");
    s.other_is_served("while uploads wait").await;
    drop(held);
    s.everything_is_given_back().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_answers_nobody_reads_stay_within_the_share() {
    let _turn = TURN.lock().await;
    let s = setup().await;
    let mut held = Vec::new();
    for n in 0..120 {
        let mut c = connect_from(READER, s.http).await;
        let head = format!("GET /large HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
        let _ = c.write_all(head.as_bytes()).await;
        held.push(c);
        if n % 20 == 19 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            s.holds_its_share(&format!("{} HTTP/1.1 connections", n + 1));
            s.other_is_served("while HTTP/1.1 answers wait").await;
        }
    }
    drop(held);
    s.everything_is_given_back().await;
}

async fn http3(from: u8, port: u16, window: Option<u32>) -> Result<Client, String> {
    let from = SocketAddr::from(([127, 0, 0, from], 0));
    let to = SocketAddr::new(LOCAL, port);
    let tls = client_config(None);
    let connecting = Client::connect_with(from, to, HOST, &tls, window);
    let opened = tokio::time::timeout(Duration::from_secs(3), connecting).await;
    opened.unwrap_or_else(|_| Err("no answer".into()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http3_answers_nobody_reads_stay_within_the_share() {
    let _turn = TURN.lock().await;
    let s = setup().await;
    let url = format!("https://{HOST}/large");
    let mut held: Vec<(Client, Vec<Box<dyn Send>>)> = Vec::new();
    let (mut ok, mut refused) = (0, 0);
    for n in 0..10 {
        let Ok(mut c) = http3(READER, s.https, Some(4096)).await else {
            refused += 1;
            continue;
        };
        let mut streams: Vec<Box<dyn Send>> = Vec::new();
        for _ in 0..50 {
            let opened = tokio::time::timeout(Duration::from_secs(3), c.open(&url)).await;
            match opened {
                Ok(Ok((200, stream))) => {
                    ok += 1;
                    streams.push(Box::new(stream));
                }
                _ => refused += 1,
            }
            if refused > 0 {
                break;
            }
        }
        held.push((c, streams));
        s.holds_its_share(&format!("{} HTTP/3 connections", n + 1));
        s.other_is_served("while HTTP/3 answers wait").await;
        let mut other = http3(OTHER, s.https, None).await.unwrap();
        let small = other.get(&format!("https://{HOST}/small")).await.unwrap();
        assert_eq!(small.0, 200);
    }
    println!("{ok} answers, {refused} refusals");
    assert!(ok >= 20, "{ok}");
    assert!(refused > 0);
    drop(held);
    s.everything_is_given_back().await;
}

/// 200 KiB that do not compress, then 16 MiB of one letter.
fn growing() -> (Vec<u8>, usize) {
    let (coded, text) = growing_to(16 << 20);
    (coded, text.len())
}

fn growing_to(more: usize) -> (Vec<u8>, Vec<u8>) {
    let mut x = 1_u64;
    let noise = std::iter::repeat_with(|| {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        b'a' + (x >> 60) as u8
    });
    let mut text: Vec<u8> = noise.take(400 << 10).collect();
    text.resize(text.len() + more, b'z');
    (gzip(&text), text)
}

/// Answers `/small` with two bytes and everything else with `coded`, at once.
async fn coded_downloads(coded: Vec<u8>) -> SocketAddr {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        coded.len()
    );
    let large = Arc::new([head.as_bytes(), &coded].concat());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let large = Arc::clone(&large);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read_buf(&mut raw).await {
                        Ok(n) if n > 0 => {}
                        _ => return,
                    }
                }
                let small = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
                let small_wanted = raw.windows(6).any(|w| w == b"/small");
                let answer = if small_wanted { &small[..] } else { &large[..] };
                let _ = s.write_all(answer).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_streamed_answer_that_expands_is_decoded_as_the_client_reads() {
    let _turn = TURN.lock().await;
    let (coded, size) = growing();
    let s = setup_with(coded_downloads(coded).await, |site| {
        site.extensions.push(ExtensionIr {
            plugin: "words".into(),
            version: 1,
            config: serde_json::json!({}),
        });
        site.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
    })
    .await;
    let head = format!("GET /large HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
    let mut c = connect_from(READER, s.http).await;
    c.write_all(head.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    c.read_to_end(&mut answer).await.unwrap();
    assert!(answer.starts_with(b"HTTP/1.1 200"));
    assert!(answer.len() > size, "{}", answer.len());
    assert!(answer.ends_with(b"0\r\n\r\n"));
    drop(answer);

    let mut held = Vec::new();
    for n in 1..=10 {
        let mut c = connect_from(READER, s.http).await;
        c.write_all(head.as_bytes()).await.unwrap();
        held.push(c);
        let mut peak = 0;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            peak = peak.max(heap().saturating_sub(s.heap));
        }
        println!("{n} answers: peak +{} KiB", peak / 1024);
        assert!(peak <= SHARE / 2, "{n} answers: the heap grew {peak}");
        s.holds_its_share(&format!("{n} answers that expand"));
        s.other_is_served("while answers expand").await;
    }
    drop(held);
    s.everything_is_given_back().await;
}

/// A download that is slower than the budget is short keeps going.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_reader_gets_all_of_a_large_answer() {
    let _turn = TURN.lock().await;
    let s = setup().await;
    let budget = &s.proxy.ctx.budget;
    let spent = budget.try_reserve(BUDGET / 100 * 90).unwrap();
    let mut c = connect_from(READER, s.http).await;
    let head = format!("GET /large HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
    c.write_all(head.as_bytes()).await.unwrap();
    let got = read_slowly(&mut c).await;
    assert!(got > LARGE, "{got}");
    drop(spent);
}

async fn read_slowly(c: &mut TcpStream) -> usize {
    let mut part = vec![0; 64 * 1024];
    let mut got = 0;
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        match c.read(&mut part).await {
            Ok(n) if n > 0 => got += n,
            _ => return got,
        }
    }
}

/// Reads whole requests with a chunked body and answers each with two bytes.
async fn uploads() -> SocketAddr {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut end = Vec::new();
                let mut buf = vec![0; 65536];
                loop {
                    match s.read(&mut buf).await {
                        Ok(n) if n > 0 => end.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                    let whole = end.starts_with(b"GET") || end.ends_with(b"\r\n0\r\n\r\n");
                    if end.ends_with(b"\r\n\r\n") && whole {
                        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                        if s.write_all(answer).await.is_err() {
                            return;
                        }
                        end.clear();
                    }
                    if !end.starts_with(b"GET") {
                        end.drain(..end.len().saturating_sub(16));
                    }
                }
            });
        }
    });
    addr
}

async fn streamed_uploads() -> Setup {
    setup_with(uploads().await, |site| site.streamed_requests = true).await
}

/// Sends a request with `body`, all but its end.
async fn upload(s: &Setup, kind: &str, coding: &str, body: &[u8]) -> TcpStream {
    let mut c = connect_from(READER, s.http).await;
    let head = format!(
        "POST /in HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\nContent-Type: {kind}\r\n{coding}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        body.len()
    );
    // A refusal can come before all is sent.
    for part in [head.as_bytes(), body, b"\r\n"] {
        let _ = c.write_all(part).await;
    }
    c
}

async fn answer(mut c: TcpStream) -> String {
    let mut raw = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(20), c.read_to_end(&mut raw));
    let _ = read.await.expect("an answer in time");
    String::from_utf8_lossy(&raw).into_owned()
}

/// Waits until the reservations do not change any more.
async fn settled(s: &Setup) -> u64 {
    let mut before = s.used();
    let mut same = 0;
    while same < 10 {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let now = s.used();
        same = if now == before { same + 1 } else { 0 };
        before = now;
    }
    before
}

fn gzip(text: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(text).unwrap();
    e.finish().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_waf_keeps_of_a_streamed_upload_counts_for_the_client() {
    let _turn = TURN.lock().await;
    let (_, text) = growing_to(5 << 20);
    let field = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n";
    let part = String::from_utf8(text[..900 << 10].to_vec()).unwrap();
    let json: Vec<String> = (0..1).map(|n| format!("\"{n}\":\"{part}\"")).collect();
    let bodies = [
        ("application/x-www-form-urlencoded", text.clone()),
        ("text/plain", text.clone()),
        (
            "multipart/form-data; boundary=b",
            [&field[..], &text].concat(),
        ),
        (
            "application/json",
            format!("{{{}}}", json.join(",")).into_bytes(),
        ),
    ];
    for (kind, body) in bodies {
        let coded = gzip(&body);
        let s = streamed_uploads().await;
        let mut watcher = s.proxy.ctx.http.live().watch().expect("a watcher");
        let mut held = Vec::new();
        for n in 1..=8 {
            held.push(upload(&s, kind, "Content-Encoding: gzip\r\n", &coded).await);
            settled(&s).await;
            s.holds_its_share(&format!("{n} of {kind}, {} bytes", body.len()));
            s.other_is_served("while uploads wait").await;
        }
        let last = answer(held.pop().unwrap()).await;
        assert!(last.starts_with("HTTP/1.1 503"), "{kind}: {last}");
        let told = async {
            loop {
                match watcher.next().await.expect("open") {
                    Received::Event(e) if e.reason == "no_memory" => break,
                    _ => {}
                }
            }
        };
        let told = tokio::time::timeout(Duration::from_secs(5), told).await;
        told.expect("the reason in the log");
        drop(held);
        s.everything_is_given_back().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_upload_held_is_given_back_however_it_ends() {
    let _turn = TURN.lock().await;
    let s = streamed_uploads().await;
    let kind = "application/x-www-form-urlencoded";
    // Close to the limit of 1 MiB.
    let text = [b"a=".to_vec(), b"some+text+".repeat(100_000)].concat();
    let attack = [&text[..], b"&id=1%27%20OR%20%271%27%3D%271"].concat();
    for (name, body, status) in [("ends", &text, "200"), ("is refused", &attack, "403")] {
        let mut c = upload(&s, kind, "", body).await;
        let held = settled(&s).await;
        assert!(held > 1_000_000, "{name}: {held}");
        c.write_all(b"0\r\n\r\n").await.unwrap();
        let answer = answer(c).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{name}: {answer}"
        );
        s.everything_is_given_back().await;
    }
    let c = upload(&s, kind, "", &text).await;
    assert!(settled(&s).await > 1_000_000);
    drop(c);
    s.everything_is_given_back().await;

    // Many large uploads at once pass while there is room.
    let mut all = Vec::new();
    for _ in 0..6 {
        all.push(upload(&s, kind, "", &text).await);
    }
    settled(&s).await;
    for mut c in all {
        c.write_all(b"0\r\n\r\n").await.unwrap();
        assert!(answer(c).await.starts_with("HTTP/1.1 200"));
    }
    s.everything_is_given_back().await;
}

/// A backend that reads the request and then says nothing, except on `/small`. It counts the
/// requests of which it has more than `len` bytes.
async fn silent(len: usize) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let whole = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&whole);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                let mut buf = vec![0; 16384];
                let mut got = 0;
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    if got <= len && got + n > len {
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                    got += n;
                    if buf.starts_with(b"GET /small") {
                        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                        let _ = s.write_all(answer).await;
                    }
                }
            });
        }
    });
    (addr, whole)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_text_of_a_judged_body_is_freed_while_the_backend_is_slow() {
    let _turn = TURN.lock().await;
    for (streamed, inspected) in [(false, false), (false, true), (true, false), (true, true)] {
        // A buffered body may have 1 MiB when it is decoded.
        let (coded, text) = growing_to(if streamed { 2 << 20 } else { 600 << 10 });
        let (to, whole) = silent(coded.len()).await;
        let s = setup_with(to, |site| {
            site.streamed_requests = streamed;
            site.long_budget = true;
            if inspected {
                site.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
                site.extensions.push(ExtensionIr {
                    plugin: "words".into(),
                    version: 1,
                    config: serde_json::json!({}),
                });
            }
        })
        .await;
        let when = format!("streamed {streamed}, response inspected {inspected}");
        let long = Duration::from_secs(120);
        let mut open = Vec::new();
        for n in 1..=6 {
            let mut c = upload(&s, "text/plain", "Content-Encoding: gzip\r\n", &coded).await;
            if streamed && open.is_empty() {
                eventually("the text counts until the verdict", long, || {
                    s.used() > text.len() as u64
                })
                .await;
            }
            c.write_all(b"0\r\n\r\n").await.unwrap();
            open.push(c);
            // One after the other, each with its verdict.
            eventually(&format!("request {n}, {when}"), long, || {
                whole.load(Ordering::Relaxed) == n && s.used() < 4 << 20
            })
            .await;
        }
        let (used, limit) = (s.used(), 2 * text.len() as u64);
        let mut held = heap();
        let start = std::time::Instant::now();
        while held > s.heap + used + limit && start.elapsed() < Duration::from_secs(10) {
            tokio::time::sleep(Duration::from_millis(10)).await;
            held = held.min(heap());
        }
        // Each still waits for its answer.
        for c in &open {
            let mut answer = [0; 200];
            let e = c.try_read(&mut answer).expect_err(&when);
            assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "{when}");
        }
        drop(open);
        s.everything_is_given_back().await;
        // A thread that judges for the first time makes caches that stay, so what the requests
        // held is what their end gives back.
        settled(&s).await;
        let held = held.saturating_sub(heap());
        println!(
            "{when}: 6 open held {} KiB, {} KiB reserved",
            held / 1024,
            used / 1024
        );
        assert!(held < used + limit, "{when}: the text is kept: {held}");
    }
}
