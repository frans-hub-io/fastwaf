//! An accepted WebSocket, and the byte tunnel for one whose messages nobody checks.

use std::io;
use std::sync::Mutex;
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::inspect::{Ending, RequestEnd, Reservation};
use crate::upstream::Upgraded;
use crate::websocket::{self, Messages};

const BUFFER: usize = 8 * 1024;

/// An accepted WebSocket, for the client's side of the connection to run.
pub(crate) struct Tunnel {
    pub(crate) backend: Upgraded,
    pub(crate) ending: Ending,
    pub(crate) idle: Duration,
    /// Set when the messages are checked; otherwise bytes are copied.
    pub(crate) messages: Option<Messages>,
    /// Memory that belongs to it.
    pub(crate) _held: Option<Reservation>,
}

impl Tunnel {
    /// Runs until the WebSocket ends. `early` are bytes the client sent already.
    pub(crate) async fn run<C: AsyncRead + AsyncWrite>(
        mut self,
        client: C,
        early: BytesMut,
        drain: &CancellationToken,
        drain_deadline: Duration,
    ) {
        let backend = &mut self.backend.io;
        if let Some(m) = &self.messages {
            websocket::run(client, backend, early, m, self.idle, drain, drain_deadline).await;
        } else {
            run(client, backend, &early, self.idle, drain, drain_deadline).await;
        }
        self.ending.set(RequestEnd::Completed);
    }
}

/// Resolves when nothing moved for `idle`.
pub(crate) async fn until_quiet(last: &Mutex<Instant>, idle: Duration) {
    loop {
        let at = last.lock().map_or_else(|_| Instant::now(), |l| *l) + idle;
        if at <= Instant::now() {
            return;
        }
        tokio::time::sleep_until(at).await;
    }
}

async fn pump<A: AsyncRead, B: AsyncWrite>(
    mut from: ReadHalf<A>,
    mut to: WriteHalf<B>,
    first: &[u8],
    last: &Mutex<Instant>,
) -> io::Result<()> {
    let touch = || {
        if let Ok(mut l) = last.lock() {
            *l = Instant::now();
        }
    };
    to.write_all(first).await?;
    to.flush().await?;
    let mut buf = vec![0_u8; BUFFER];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return to.shutdown().await;
        }
        touch();
        to.write_all(&buf[..n]).await?;
        to.flush().await?;
        touch();
    }
}

/// Copies both ways until both sides closed, one failed, nothing moved for `idle`, or
/// `drain_deadline` passed after `drain`. `early` are bytes the client sent already.
async fn run<C, B>(
    client: C,
    backend: B,
    early: &[u8],
    idle: Duration,
    drain: &CancellationToken,
    drain_deadline: Duration,
) where
    C: AsyncRead + AsyncWrite,
    B: AsyncRead + AsyncWrite,
{
    let last = Mutex::new(Instant::now());
    let (cr, cw) = tokio::io::split(client);
    let (br, bw) = tokio::io::split(backend);
    let both = async {
        let _ = tokio::try_join!(pump(cr, bw, early, &last), pump(br, cw, &[], &last));
    };
    let drained = async {
        drain.cancelled().await;
        tokio::time::sleep(drain_deadline).await;
    };
    tokio::select! {
        () = both => {}
        () = until_quiet(&last, idle) => {}
        () = drained => {}
    }
}
