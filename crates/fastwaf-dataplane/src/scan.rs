//! The scanner of uploaded files (`fileScan`): ClamAV's `INSTREAM` command or an ICAP service
//! (RFC 3507, `REQMOD`). Each file gets its own connection.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use fastwaf_core::{BoxFut, FileScanner, ScanOutcome};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use crate::metrics::Metrics;

/// Part of a file sent to ClamAV at once.
const CHUNK: usize = 64 * 1024;
/// The longest answer that is read.
const MAX_ANSWER: u64 = 64 * 1024;

/// How the scanner is spoken to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    /// The daemon of ClamAV.
    #[default]
    Clamav,
    /// An ICAP service.
    Icap,
}

/// `fileScan`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct FileScanConfig {
    /// Protocol.
    pub engine: Engine,
    /// `host:port`; empty: no scanner.
    pub address: String,
    /// Name of the ICAP service.
    pub service: String,
    /// Longest time for the files of one request, waiting for a free place included.
    pub timeout_seconds: u64,
    /// Requests whose files are scanned at the same time.
    pub max_concurrent: usize,
}

impl Default for FileScanConfig {
    fn default() -> Self {
        FileScanConfig {
            engine: Engine::Clamav,
            address: String::new(),
            service: "avscan".into(),
            timeout_seconds: 10,
            max_concurrent: 8,
        }
    }
}

impl FileScanConfig {
    /// What is wrong with it.
    pub fn problem(&self) -> Option<(&'static str, &'static str)> {
        let port = self.address.rsplit_once(':').map(|(_, p)| p.parse::<u16>());
        let plain = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_./:[]".contains(&b))
        };
        if !self.address.is_empty() && (!matches!(port, Some(Ok(1..))) || !plain(&self.address)) {
            Some(("fileScan.address", "must be host:port"))
        } else if self.service.is_empty() || !plain(&self.service) {
            Some(("fileScan.service", "must be the name of an ICAP service"))
        } else if !(1..=60).contains(&self.timeout_seconds) {
            Some(("fileScan.timeoutSeconds", "must be 1 to 60"))
        } else if !(1..=1000).contains(&self.max_concurrent) {
            Some(("fileScan.maxConcurrent", "must be 1 to 1000"))
        } else {
            None
        }
    }
}

/// The clients with files at the scanner: each has at most half of the places.
struct Clients {
    most: usize,
    /// The places of each client and how many turns share them.
    waiting: Mutex<HashMap<IpAddr, (Arc<Semaphore>, usize)>>,
}

/// The places of one client; its entry goes with the last of them.
struct Turn {
    clients: Arc<Clients>,
    client: IpAddr,
    places: Arc<Semaphore>,
}

impl Clients {
    fn turn(self: &Arc<Self>, client: Option<IpAddr>) -> Turn {
        let client = match client.map(|ip| ip.to_canonical()) {
            Some(IpAddr::V6(ip)) => {
                IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)))
            }
            Some(ip) => ip,
            None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        let (places, turns) = waiting
            .entry(client)
            .or_insert_with(|| (Arc::new(Semaphore::new(self.most)), 0));
        *turns += 1;
        Turn {
            places: Arc::clone(places),
            clients: Arc::clone(self),
            client,
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut waiting = self
            .clients
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((_, turns)) = waiting.get_mut(&self.client) {
            *turns -= 1;
            if *turns == 0 {
                waiting.remove(&self.client);
            }
        }
    }
}

/// The scanner of the installation.
pub struct Scanner {
    cfg: Arc<FileScanConfig>,
    places: Arc<Semaphore>,
    clients: Arc<Clients>,
    metrics: Arc<Metrics>,
}

impl std::fmt::Debug for Scanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Scanner({})", self.cfg.address)
    }
}

impl Scanner {
    /// The scanner of `cfg`; without an address every scan fails.
    pub fn new(cfg: &FileScanConfig, metrics: Arc<Metrics>) -> Self {
        Scanner {
            places: Arc::new(Semaphore::new(cfg.max_concurrent)),
            clients: Arc::new(Clients {
                most: (cfg.max_concurrent / 2).max(1),
                waiting: Mutex::default(),
            }),
            cfg: Arc::new(cfg.clone()),
            metrics,
        }
    }
}

impl FileScanner for Scanner {
    fn scan(&self, client: Option<IpAddr>, files: Vec<Bytes>) -> BoxFut<'static, ScanOutcome> {
        let (cfg, places) = (Arc::clone(&self.cfg), Arc::clone(&self.places));
        let metrics = Arc::clone(&self.metrics);
        let clients = Arc::clone(&self.clients);
        Box::pin(async move {
            let work = async {
                // First the client's own queue, so that it cannot fill the common one.
                let turn = clients.turn(client);
                let _own = turn.places.acquire().await.ok()?;
                let _place = places.acquire_owned().await.ok()?;
                for f in files {
                    match scan_one(&cfg, &f).await? {
                        ScanOutcome::Clean => {}
                        other => return Some(other),
                    }
                }
                Some(ScanOutcome::Clean)
            };
            let limit = Duration::from_secs(cfg.timeout_seconds);
            let out = tokio::time::timeout(limit, work)
                .await
                .ok()
                .flatten()
                .unwrap_or(ScanOutcome::Failed);
            metrics.file_scan(match out {
                ScanOutcome::Clean => "clean",
                ScanOutcome::Found(_) => "found",
                ScanOutcome::Failed => "failed",
            });
            out
        })
    }
}

async fn scan_one(cfg: &FileScanConfig, file: &[u8]) -> Option<ScanOutcome> {
    if cfg.address.is_empty() {
        return None;
    }
    let io = TcpStream::connect(&cfg.address).await.ok()?;
    match cfg.engine {
        Engine::Clamav => clamav(io, file).await,
        Engine::Icap => icap(io, &cfg.address, &cfg.service, file).await,
    }
}

/// A scanner may answer and close before it read everything, so an error while sending is left
/// to the answer.
async fn clamav<S: AsyncRead + AsyncWrite + Unpin>(mut io: S, file: &[u8]) -> Option<ScanOutcome> {
    let sent = async {
        io.write_all(b"zINSTREAM\0").await?;
        for part in file.chunks(CHUNK) {
            io.write_all(&u32::try_from(part.len()).unwrap_or(0).to_be_bytes())
                .await?;
            io.write_all(part).await?;
        }
        io.write_all(&[0; 4]).await?;
        io.flush().await
    };
    let _: std::io::Result<()> = sent.await;
    let mut raw = Vec::new();
    let _ = io.take(MAX_ANSWER).read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw);
    let answer = text
        .trim_end_matches(['\0', '\n'])
        .strip_prefix("stream: ")?;
    match answer.strip_suffix(" FOUND") {
        Some(name) => Some(ScanOutcome::Found(name.to_owned())),
        None => (answer == "OK").then_some(ScanOutcome::Clean),
    }
}

async fn icap<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    address: &str,
    service: &str,
    file: &[u8],
) -> Option<ScanOutcome> {
    let http = format!(
        "POST /upload HTTP/1.1\r\nHost: upload\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        file.len()
    );
    let head = format!(
        "REQMOD icap://{address}/{service} ICAP/1.0\r\nHost: {address}\r\nUser-Agent: FastWAF\r\nAllow: 204\r\nConnection: close\r\nEncapsulated: req-hdr=0, req-body={}\r\n\r\n{http}{:x}\r\n",
        http.len(),
        file.len()
    );
    let sent = async {
        io.write_all(head.as_bytes()).await?;
        io.write_all(file).await?;
        io.write_all(b"\r\n0\r\n\r\n").await?;
        io.flush().await
    };
    let _: std::io::Result<()> = sent.await;
    let mut raw = Vec::new();
    let mut part = [0; 4096];
    let end = loop {
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        let n = io.read(&mut part).await.ok().filter(|n| *n > 0)?;
        raw.extend_from_slice(&part[..n]);
        if raw.len() as u64 > MAX_ANSWER {
            return None;
        }
    };
    let text = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut lines = text.split("\r\n");
    let status = lines.next()?.strip_prefix("ICAP/1.0 ")?.get(..3)?;
    let headers: Vec<(String, &str)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim()))
        .collect();
    let header = |name: &str| headers.iter().find(|(n, _)| n == name).map(|(_, v)| *v);
    let threat = header("x-infection-found")
        .map(|v| {
            v.split(';')
                .find_map(|p| p.trim().strip_prefix("Threat="))
                .unwrap_or("unnamed")
        })
        .or_else(|| header("x-virus-id"))
        .or_else(|| header("x-violations-found").map(|_| "violation"));
    match (status, threat) {
        ("200" | "204", Some(t)) => Some(ScanOutcome::Found(t.to_owned())),
        ("204", None) => Some(ScanOutcome::Clean),
        // An answer in place of the request refuses it; the request itself lets it pass.
        ("200", None) => match header("encapsulated")? {
            e if e.starts_with("res-") => Some(ScanOutcome::Found("refused".into())),
            e if e.starts_with("req-") => Some(ScanOutcome::Clean),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `f` against a scanner that answers `answer`; returns the outcome and what it read.
    async fn ask(engine: Engine, answer: &'static str) -> (Option<ScanOutcome>, Vec<u8>) {
        let (ours, mut theirs) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let end: &[u8] = match engine {
                Engine::Clamav => &[0; 4],
                Engine::Icap => b"\r\n0\r\n\r\n",
            };
            let mut got = Vec::new();
            let mut b = [0; 1024];
            while !got.ends_with(end) {
                let n = theirs.read(&mut b).await.unwrap();
                got.extend_from_slice(&b[..n]);
            }
            theirs.write_all(answer.as_bytes()).await.unwrap();
            got
        });
        let out = match engine {
            Engine::Clamav => clamav(ours, b"file").await,
            Engine::Icap => icap(ours, "av:1344", "avscan", b"file").await,
        };
        (out, server.await.unwrap())
    }

    #[tokio::test]
    async fn clamav_gets_the_file_in_chunks() {
        let (out, got) = ask(Engine::Clamav, "stream: OK\0").await;
        assert_eq!(out, Some(ScanOutcome::Clean));
        assert_eq!(got, b"zINSTREAM\0\0\0\0\x04file\0\0\0\0");
        let (out, _) = ask(Engine::Clamav, "stream: Win.Test.EICAR_HDB-1 FOUND\0").await;
        assert_eq!(out, Some(ScanOutcome::Found("Win.Test.EICAR_HDB-1".into())));
        for bad in [
            "INSTREAM size limit exceeded. ERROR\0",
            "",
            "stream: x ERROR\0",
        ] {
            assert_eq!(ask(Engine::Clamav, bad).await.0, None, "{bad}");
        }
    }

    #[tokio::test]
    async fn icap_gets_a_request_with_the_file() {
        let (out, got) = ask(
            Engine::Icap,
            "ICAP/1.0 204 No Content\r\nISTag: \"1\"\r\n\r\n",
        )
        .await;
        assert_eq!(out, Some(ScanOutcome::Clean));
        let got = String::from_utf8(got).unwrap();
        assert!(
            got.starts_with("REQMOD icap://av:1344/avscan ICAP/1.0\r\n"),
            "{got}"
        );
        let (icap, rest) = got.split_once("\r\n\r\n").unwrap();
        let (http, _) = rest.split_once("4\r\nfile\r\n0\r\n\r\n").unwrap();
        assert!(icap.ends_with(&format!("req-body={}", http.len())), "{got}");
        let found = |n: &str| Some(ScanOutcome::Found(n.into()));
        for (answer, want) in [
            (
                "ICAP/1.0 200 OK\r\nX-Infection-Found: Type=0; Resolution=2; Threat=EICAR;\r\nEncapsulated: res-hdr=0, res-body=9\r\n\r\n",
                found("EICAR"),
            ),
            ("ICAP/1.0 200 OK\r\nX-Virus-ID: A B\r\n\r\n", found("A B")),
            (
                "ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=0, null-body=9\r\n\r\n",
                found("refused"),
            ),
            (
                "ICAP/1.0 200 OK\r\nEncapsulated: req-hdr=0, req-body=9\r\n\r\n",
                Some(ScanOutcome::Clean),
            ),
            ("ICAP/1.0 404 Service not found\r\n\r\n", None),
            ("ICAP/1.0 200 OK\r\n", None),
        ] {
            assert_eq!(ask(Engine::Icap, answer).await.0, want, "{answer}");
        }
    }

    #[tokio::test]
    async fn a_scanner_that_does_not_answer_fails_in_time() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = |address: String| FileScanConfig {
            address,
            timeout_seconds: 1,
            ..FileScanConfig::default()
        };
        let silent = cfg(l.local_addr().unwrap().to_string());
        for c in [silent, cfg(String::new())] {
            assert!(c.problem().is_none());
            let s = Scanner::new(&c, Arc::new(Metrics::new("community")));
            assert_eq!(
                s.scan(None, vec![Bytes::from_static(b"x")]).await,
                ScanOutcome::Failed
            );
        }
        for bad in ["clamav", "clamav:0", "a b:1", "a:99999"] {
            assert!(cfg(bad.into()).problem().is_some(), "{bad}");
        }
    }
    #[tokio::test]
    async fn one_client_gets_a_part_of_the_places() {
        let ip = |s: &str| s.parse::<IpAddr>().ok();
        let clients = Arc::new(Clients {
            most: 1,
            waiting: Mutex::default(),
        });
        let a = clients.turn(ip("2001:db8::1"));
        let held = a.places.try_acquire().unwrap();
        let same = clients.turn(ip("2001:db8::2"));
        assert!(same.places.try_acquire().is_err());
        assert!(clients.turn(ip("203.0.113.1")).places.try_acquire().is_ok());
        drop(held);
        assert!(same.places.try_acquire().is_ok());
        drop((a, same));
        assert!(clients.waiting.lock().unwrap().is_empty());
    }
}
